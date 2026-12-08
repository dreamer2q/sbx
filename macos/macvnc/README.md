# macVNC patch (GPL-2.0)

`macvnc-sbx.diff` applies to [LibVNC/macVNC](https://github.com/LibVNC/macVNC) at
`6c45640168dd170120d96661b3b711d283257166`. It adds:

- `-vdserial N`: capture only the virtual display with that serial (one display per sandbox)
- tile diffing: only changed 32×32 tiles are sent (instead of whole frames)
- client-side cursor
- `-vdsock PATH`: noVNC "resize=remote" → asks `sbx-vdisplay` to change the display size, then exits;
  launchd restarts it at the new size
- keyboard init uses the current keyboard *layout* (falls back to an ASCII-capable one), so macVNC no longer
  crashes at startup while an input method such as Chinese Pinyin is selected
- `-vdgid GID`: every 3 s fit / confine windows of processes in that group to the display (Accessibility API),
  and bring them to the front on key / button input

## Stable signature (so TCC grants survive rebuilds)

macOS ties Screen Recording / Accessibility grants to the code signature. Ad-hoc signatures change every build,
so sign with a self-signed code-signing certificate kept in its own keychain:

```bash
security unlock-keychain -p "$KEYCHAIN_PASS" sbx.keychain-db
B=build/macVNC.app
/usr/libexec/PlistBuddy -c "Set :CFBundleIdentifier local.sbx.macvnc" $B/Contents/Info.plist
/usr/libexec/PlistBuddy -c "Set :CFBundleName sbx-macVNC" $B/Contents/Info.plist
codesign --force --deep --keychain sbx.keychain-db -s <cert SHA1> --identifier local.sbx.macvnc $B
rm -rf /Applications/macVNC.app && cp -R $B /Applications/macVNC.app
```

Then grant Screen Recording and Accessibility to `/Applications/macVNC.app` once.
