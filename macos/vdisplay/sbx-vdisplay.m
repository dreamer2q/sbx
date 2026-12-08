// sbx-vdisplay NAME WIDTH HEIGHT [hidpi=1] [serial] [control.sock]
// Creates a virtual display (private CGVirtualDisplay API, as used by DeskPad / Chromium tests)
// and keeps it alive until the process is killed. Prints "displayID=<id> bounds=x,y,w,h".
// If a control socket path is given, accepts lines "W H\n" on it and switches the display to
// that size (points), replying "ok W H" / "same W H" / "err ...". Used by macVNC for
// client-driven resize (noVNC resize=remote).
// Must run inside the logged-in GUI session (launchctl asuser <uid> ...).
#import <Foundation/Foundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <AppKit/AppKit.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>

@interface CGVirtualDisplayDescriptor : NSObject
@property (retain, nonatomic) dispatch_queue_t queue;
@property (retain, nonatomic) NSString *name;
@property (nonatomic) unsigned int maxPixelsHigh;
@property (nonatomic) unsigned int maxPixelsWide;
@property (nonatomic) CGSize sizeInMillimeters;
@property (nonatomic) unsigned int productID;
@property (nonatomic) unsigned int vendorID;
@property (nonatomic) unsigned int serialNum;
@property (copy, nonatomic) void (^terminationHandler)(id, id);
@end

@interface CGVirtualDisplayMode : NSObject
- (instancetype)initWithWidth:(unsigned int)width height:(unsigned int)height refreshRate:(double)refreshRate;
@end

@interface CGVirtualDisplaySettings : NSObject
@property (retain, nonatomic) NSArray *modes;
@property (nonatomic) unsigned int hiDPI;
@end

@interface CGVirtualDisplay : NSObject
- (instancetype)initWithDescriptor:(CGVirtualDisplayDescriptor *)descriptor;
- (BOOL)applySettings:(CGVirtualDisplaySettings *)settings;
@property (readonly, nonatomic) unsigned int displayID;
@end

enum { MIN_W = 640, MIN_H = 480, MAX_PT = 2560 };  // points; pixels are 2x when hidpi
static CGVirtualDisplay *display;
static unsigned int curW, curH, hidpi;

static void report(void) {
  CGRect b = CGDisplayBounds(display.displayID);
  printf("displayID=%u bounds=%d,%d,%d,%d pixels=%zux%zu\n", display.displayID, (int)b.origin.x, (int)b.origin.y,
         (int)b.size.width, (int)b.size.height, CGDisplayPixelsWide(display.displayID), CGDisplayPixelsHigh(display.displayID));
  fflush(stdout);
}

static BOOL applySize(unsigned int w, unsigned int h) {
  CGVirtualDisplaySettings *s = [[CGVirtualDisplaySettings alloc] init];
  s.hiDPI = hidpi;
  s.modes = @[[[CGVirtualDisplayMode alloc] initWithWidth:w height:h refreshRate:60]];
  if (![display applySettings:s]) return NO;
  curW = w; curH = h;
  return YES;
}

static void serveControl(const char *path) {
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  struct sockaddr_un a = {0};
  a.sun_family = AF_UNIX;
  strlcpy(a.sun_path, path, sizeof a.sun_path);
  unlink(path);
  mode_t old = umask(0077);
  if (bind(fd, (struct sockaddr *)&a, sizeof a) || listen(fd, 4)) { perror("control socket"); exit(1); }
  umask(old);
  dispatch_source_t src = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, fd, 0, dispatch_get_main_queue());
  dispatch_source_set_event_handler(src, ^{
    int c = accept(fd, NULL, NULL);
    if (c < 0) return;
    struct timeval tv = {2, 0};
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    char buf[64] = {0};
    ssize_t n = read(c, buf, sizeof buf - 1);
    unsigned int w = 0, h = 0;
    char out[96];
    if (n <= 0 || sscanf(buf, "%u %u", &w, &h) != 2) {
      snprintf(out, sizeof out, "err bad request\n");
    } else {
      w &= ~1u; h &= ~1u;  // even sizes
      if (w < MIN_W) w = MIN_W; if (h < MIN_H) h = MIN_H;
      if (w > MAX_PT) w = MAX_PT; if (h > MAX_PT) h = MAX_PT;
      if (w == curW && h == curH) snprintf(out, sizeof out, "same %u %u\n", w, h);
      else if (applySize(w, h)) { snprintf(out, sizeof out, "ok %u %u\n", w, h); fprintf(stderr, "resized to %ux%u\n", w, h); }
      else snprintf(out, sizeof out, "err applySettings failed\n");
    }
    write(c, out, strlen(out));
    close(c);
  });
  dispatch_resume(src);
  static dispatch_source_t keep; keep = src;
}

int main(int argc, const char *argv[]) {
  @autoreleasepool {
    if (argc < 4) {
      fprintf(stderr, "usage: sbx-vdisplay NAME WIDTH HEIGHT [hidpi=1] [serial] [control.sock]\n");
      return 2;
    }
    NSString *name = [NSString stringWithUTF8String:argv[1]];
    unsigned int w = (unsigned int)atoi(argv[2]), h = (unsigned int)atoi(argv[3]);
    hidpi = argc > 4 ? (unsigned int)atoi(argv[4]) : 1;
    unsigned int serial = argc > 5 ? (unsigned int)atoi(argv[5]) : 0x5B10;
    [NSApplication sharedApplication];  // connect to the window server of this session

    CGVirtualDisplayDescriptor *d = [[CGVirtualDisplayDescriptor alloc] init];
    d.queue = dispatch_get_main_queue();
    d.name = name;
    // allow later resizes up to MAX_PT x MAX_PT points
    d.maxPixelsWide = MAX_PT * (hidpi ? 2 : 1);
    d.maxPixelsHigh = MAX_PT * (hidpi ? 2 : 1);
    d.sizeInMillimeters = CGSizeMake(w * 0.21, h * 0.21);  // ~ a 14" laptop panel; affects reported DPI only
    d.vendorID = 0x610;   // Apple
    d.productID = 0xA050 + (serial & 0xF);
    d.serialNum = serial;
    d.terminationHandler = ^(id a, id b) { fprintf(stderr, "virtual display terminated\n"); exit(1); };

    display = [[CGVirtualDisplay alloc] initWithDescriptor:d];
    if (!display || display.displayID == 0) { fprintf(stderr, "failed to create virtual display\n"); return 1; }
    if (!applySize(w, h)) { fprintf(stderr, "applySettings failed\n"); return 1; }
    if (argc > 6) serveControl(argv[6]);

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ report(); });
    signal(SIGTERM, SIG_DFL);
    [[NSRunLoop mainRunLoop] run];
  }
  return 0;
}
