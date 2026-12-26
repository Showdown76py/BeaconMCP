# Connector artwork

`generic.svg` is the local BeaconMCP fallback. The files under
`simpleicons/` come from [Simple Icons](https://simpleicons.org/) version
16.30.0, distributed under [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/).
The original source is the `icons/` directory of the pinned `simple-icons`
npm package. `_meta.json` retains the title and brand hex code from its
`data/simple-icons.json`. The trademarks belong to their respective owners.

[Client identification](../../client_identity.py) maps known names and
callback destinations to display hints. Claude and Claude Code use the
bundled Claude mark. The resolver can try a site favicon for ChatGPT and
Codex. Registered logos and website icons are subject to the server's
remote image checks. A missing image can fall back to the generic mark.
The browser receives a local `/oauth/logo/` URL.

A display hint cannot authenticate a client. Review the redirect destination,
account and requested access on the consent screen.

When adding an icon, record its source and rights, check its SVG contents
and update `_meta.json`. Add a mapping to `_SI_ALIASES` only if normalization
cannot identify the correct slug. Run the
[identity tests](../../../../tests/test_client_identity.py) and the
[archive comparison](../../../../scripts/check_dist.py).
