- macOS: the full agent can run from `/opt/sentinelgo/SentinelGo.app`, the bundle that will
  carry the Endpoint Security entitlement (#693). From the bundle, auto-update installs the
  bundle-signed binary of each release and keeps the bundle intact; if that binary doesn't fit
  the installed bundle, it installs the release's plain binary instead, so updates never stop.
  Installing the bundle removes the old `/opt/sentinelgo/sentinelgo`. The device's MDM
  inventory reports the layout (`bundle` or `bare`), whether the bundle's signature verifies
  and when its provisioning profile expires. The read-only build stays a plain binary.
