// sbx-wincount PID... : for each PID print "PID N" where N = number of normal (layer 0), on-screen windows
// of a usable size it owns. Off-screen ones do not count: Chrome keeps a hidden 500x500 window even with
// no browser window open, and a minimized window cannot be restored from a sandbox screen (no Dock). Must run in the desktop user's GUI session
// (sbx-macd calls it via `launchctl asuser`). Needs no TCC permission: only owner PID, layer and bounds are read.
#include <CoreGraphics/CoreGraphics.h>
#include <stdio.h>
#include <stdlib.h>

static long num(CFDictionaryRef d, CFStringRef k) {
    long v = -1;
    CFNumberRef n = CFDictionaryGetValue(d, k);
    if (n) CFNumberGetValue(n, kCFNumberLongType, &v);
    return v;
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: sbx-wincount PID...\n"); return 2; }
    CFArrayRef list = CGWindowListCopyWindowInfo(kCGWindowListOptionAll, kCGNullWindowID);
    if (!list) { fprintf(stderr, "no window list (not in a GUI session?)\n"); return 1; }
    CFIndex total = CFArrayGetCount(list);
    for (int a = 1; a < argc; a++) {
        long pid = atol(argv[a]), n = 0;
        for (CFIndex i = 0; i < total; i++) {
            CFDictionaryRef w = CFArrayGetValueAtIndex(list, i);
            if (num(w, kCGWindowOwnerPID) != pid || num(w, kCGWindowLayer) != 0) continue;
            CFBooleanRef on = CFDictionaryGetValue(w, kCGWindowIsOnscreen);
            if (!on || !CFBooleanGetValue(on)) continue;
            CGRect r;
            CFDictionaryRef b = CFDictionaryGetValue(w, kCGWindowBounds);
            if (b && CGRectMakeWithDictionaryRepresentation(b, &r) && r.size.width >= 100 && r.size.height >= 100) n++;
        }
        printf("%ld %ld\n", pid, n);
    }
    CFRelease(list);
    return total > 0 ? 0 : 1;   // an empty list means we could not see the session: callers must not act on it
}
