# Upgrading configuration

The YAML `features.dashboard` and `features.ssh.enabled` settings now affect
the running service. Dynamic client registration requires an enabled
dashboard. Set `features.dashboard.enabled: true` without a disabling
environment override, or turn off dynamic registration. An omitted boolean
uses its default; an explicitly empty one keeps the legacy false behavior.
A malformed value now names the affected key.

The wizard retains access permissions and ownership when replacing existing
YAML, including the POSIX ACL on Linux where supported. It keeps existing
trusted symbolic links and saves to their target; for a privileged save of an
untrusted or chained link, specify the real path explicitly. New YAML, the
environment file and backups use private permissions. An existing YAML file
with literal secrets should already have appropriately restrictive access.
Recreate a container with a file bind mount if it continues to see the old
inode after replacement. Renaming an inventory identity creates a new entry;
review any advanced settings rather than assuming they were copied.
