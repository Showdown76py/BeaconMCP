# Choosing a confirmation profile

The default profile keeps the existing list of tools that ask for
confirmation. Set `server.confirm_profile: extended` to opt in to a broader
list that includes commands, guest file operations and disruptive lifecycle
actions. An explicit `server.confirm_tools` list replaces the selected
profile's list, including when that list is empty.

`server.confirm_strict` still determines whether a call is refused when it
requires approval but the client cannot show the dialog. It does not choose
which tools ask. For a fail-closed extended policy, opt into both settings:

```yaml
server:
  confirm_profile: extended
  confirm_strict: true
```

With no profile setting, upgrading does not silently expand the list.
Dashboard chat asks for approval separately, and embedded panels cannot
answer a server confirmation on behalf of the operator. A panel call that
requires server confirmation must be made through a supported flow instead.
