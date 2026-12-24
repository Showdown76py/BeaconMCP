# Client registry and native callbacks

A running BeaconMCP process that has already loaded a client registry
retains its known clients if that registry becomes unavailable. It refuses
registry changes until the backing store is restored, rather than rebuilding
it from a potentially stale cache. A readable, empty registry is authoritative.
A new installation can still create its initial registry.

A registered HTTP loopback callback may use a different local port for each
sign-in, as specified for native clients by RFC 8252. All other parts of the
registered callback still have to match. The issued authorization code still
uses the exact callback URI from the authorization request.
