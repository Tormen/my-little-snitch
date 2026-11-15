# my-little-snitch

Little Snitch's rules and traffic from the command line, as root: list the
rules, add or remove one, clean out the outdated ones, and see what one
program connected to.

Little Snitch's own `littlesnitch` can export and restore the WHOLE rule
model and print the traffic log, but has no command for one rule.
my-little-snitch edits the exported model and restores it -- carefully, see
"How a change is made".

## Needs

- root (littlesnitch refuses anyone else)
- Little Snitch > Settings > Security > "Allow access via Terminal" on
- once per machine: `my-little-snitch diag roundtrip go` -- export, restore
  unchanged, compare. Until it has passed, every change is refused.

## Commands

    my-little-snitch list [<FILTER>]
    my-little-snitch allow [go] <PROCESS> <REMOTE> [--incoming] [--port <N>|any] [--udp|--icmp] [--host|--address] [--owner <USER>|anyone|system] [--via <PROGRAM>]
    my-little-snitch deny  [go] <PROCESS> <REMOTE> ...
    my-little-snitch remove [go] [<ID>..]
    my-little-snitch cleanup [go]
    my-little-snitch upgrade [go]
    my-little-snitch log [<PROCESS>|<FILTER>] [--since 1h] [--denied]
    my-little-snitch watch
    my-little-snitch diag roundtrip [go] | diag events [--since 10m]
    my-little-snitch --install [go]
    my-little-snitch --test-send

Every command that changes rules shows what it would do; with `go` it does it.

**list** -- one line per rule: an ID (6 hex), a TAB (so `cut -f 1` takes
it), then process (and `via` the program it runs through -- curl, for a
script that calls it), action (`in` or `both` before it when not outgoing),
remote, protocol/port, owner, and -- where there is something to do -- one
token saying what:

| token | means |
|---|---|
| `cleanup?[never-matches]` | a `*` where Little Snitch has none: it matches nothing (see below) |
| `cleanup?[program-gone]` | the program it names, or its via program, no longer exists |
| `cleanup?[user-gone]` | its owner uid is no user on this machine |
| `cleanup?[expired]` | an expired temporary rule (Little Snitch's "suggestion") |
| `allow?[version-path]` | works, but names one Homebrew version: breaks on the next upgrade -- `allow go` its program again, then `remove go` this one |
| `blocks?[<ID>]` | a deny that wins over a part of allow `<ID>`: a host inside its domain, or an address its host resolves to (Little Snitch prefers the more specific server) |

When the newest version of a versioned Homebrew formula is installed beside
the one just before it (`python@3.16`, rules for `python@3.15` only), `list`
prints, under the rules shown, the `allow go` line for each rule of the one
before that the newest lacks. A rule left only on an older version
(`python@3.12`) is not offered: it was not carried before either, and
carrying it would widen what the new version may reach. A rule `allow` cannot write (a list of domains or hosts, a port list,
both ways) is shown instead, to add in Little Snitch -- or `upgrade` adds them
all.

The ID is a hash of the rule without Little Snitch's counters, so it stays
the same from one `list` to the next; a changed rule gets a new one.

**allow / deny** -- an outgoing rule, or with `--incoming` an incoming one. PROCESS is `any`, a path, or a name
found on `$PATH` and `PROGRAM_PATH` (`aria2c`). A signed program is its code
identity, as Little Snitch's alert writes it: an Apple one
`identifier.APPLE/com.apple.curl`, one signed with a Developer ID
`identifier.<TEAM>/<identifier>` -- a Homebrew cask's, whose path names its
version, among them. Any other -- unsigned, or ad-hoc signed as Homebrew's own
builds are -- is its path; a Homebrew program gets `*`
for its version folder, as Little Snitch's own alert writes it -- and a
Python is its `Python.app`, which is what connects. Either way the rule
survives upgrades:

    my-little-snitch allow /opt/homebrew/bin/python3 api.example.org
     >>> process: /opt/homebrew/Cellar/python@3.15/*/Frameworks/Python.framework/Versions/3.15/Resources/Python.app/Contents/MacOS/Python
        > (from /opt/homebrew/bin/python3 = ...: a Python connects as its Python.app; its version folder made '*', ...)
     >>> would add: ...  allow  api.example.org  tcp/443  alice

    my-little-snitch allow /opt/homebrew/bin/tool api.example.org
     >>> process: ABCDE12345/org.example.tool
        > (from /opt/homebrew/bin/tool: named by its code identity, as Little Snitch's alert writes a signed program, ...)
     >>> would add: ABCDE12345/org.example.tool  allow  api.example.org  tcp/443  alice

Little Snitch has no wildcards in process paths but this one: a `*` for the
folder of Homebrew's version, right after `Cellar/<formula>/` (its
developers, 2026-10). A `*` anywhere else -- `python@*`, `Versions/*` -- is
stored by `restore-model` and never matches, so my-little-snitch refuses it.
A new minor version (`python@3.16`) is another program: `upgrade go` carries
the rules over.

REMOTE is a domain (and its hosts), a host with `--host`, addresses with
`--address` -- one, a pattern (`203.0.113.*`) or a list (`a, b`, as
Little Snitch writes one; it stores the list sorted, so a list's order makes
no other rule) -- `any`, or `local-net`: one kind per rule, a mix is refused. `--port`
defaults to 443 (tcp), `--owner` to `OWNER_DEFAULT`. `--udp` makes it a udp rule; it
needs `--port` (dns is 53), since 443 is tcp's default. `--icmp` makes it an
icmp rule (ping) and takes no `--port`. A rule that is already
there is said, never doubled.

`--incoming` turns it round: connections TO PROCESS from REMOTE -- a server.
It needs `--port`, since what a program listens on only the caller knows;
`--port any` is Little Snitch's "Any incoming connection":

    my-little-snitch allow go syncthing any --incoming --port any --owner anyone

`--via <PROGRAM>` is the program PROCESS connects through -- curl, run by a
script or by brew -- found the same way as PROCESS and written as Little Snitch stores one (a
signed program by its code identity, `APPLE/com.apple.curl`). A script PROCESS is then
`script.<path>`, as Little Snitch names the scripts it shows "via" something.
The rule's proof is the via program's log (`log curl`): it is what connects.

    my-little-snitch allow go /usr/local/bin/fetch.sh example.org --via curl

**An unsigned program also gets its rule for "any via" it.** A program
Little Snitch names by its path -- unsigned, or ad-hoc signed as Homebrew's
builds are -- is "Terminal via Python" when a terminal runs it (iTerm, Claude
Code's `claude`, any app), and Little Snitch does not apply the program's own
rule to that: it has no code signature. So `allow` and `deny` write, beside
such a program's rule, the same rule for any process via the program, which
Little Snitch does apply there (my-mail's terminal run on server, 2026-11-15).
It lets through nothing the program's own rule does not. A signed program,
`any`, a script and a rule with `--via` get none. A rule already there
without its twin gets the twin, so a tool's `--install` run again adds what
an older version left out:

    my-little-snitch allow go python3 imap.example.org --port 993
     >>> added: any via /opt/homebrew/Cellar/python@3.15/*/.../Python  allow  imap.example.org  tcp/993  alice   (Python is not signed: run from a terminal, it is '<terminal> via Python' to Little Snitch, ...)
     >>> added: /opt/homebrew/Cellar/python@3.15/*/.../Python  allow  imap.example.org  tcp/993  alice  [rules 812 -> 814]

**allow clears the denies that beat it.** Little Snitch decides between two
rules that match a connection in this order (its help, "Rule precedence"),
the first difference deciding: Priority set; the more specific server (an
address, a host, a domain, any); the shorter port range; a protocol over any;
a program over any process; a program via a tool over the program alone; an
owner over anyone; one direction over both; deny over allow. So `allow`
removes, in the same change and under the same backup, each live deny that
covers its connections (the same server or one containing it, ports
including its own, the same program or any, the same owner or anyone) and
wins that order: it has Priority, or it is the same rule as a deny. Each is
named with its ID and the step that decides:

    my-little-snitch allow go aria2c example.org
     >>> removing 1d8939: /opt/homebrew/Cellar/aria2/*/bin/aria2c  deny  example.org  tcp/443  alice
        > it wins over this allow: the same program, server, port and owner, and a deny beats an allow
     >>> added: /opt/homebrew/Cellar/aria2/*/bin/aria2c  allow  example.org  tcp/443  alice  [rules 812 -> 812]
        > removed 1 deny(s); all of it is in /var/db/root/my-little-snitch/2026-11-07_141502.json

A deny for a part of the allow's remote -- a host of the allowed domain, or
an address the allowed host resolves to -- wins there, and may be meant: it
is left, and said with the line that removes it. A deny the allow wins over
(any process, a wider port range) is left; `-V` names it. `deny` never
removes an allow. An allow already there still loses the denies that beat it.

**remove** -- by ID, as arguments or one per line on stdin:

    my-little-snitch list python@3.10 | cut -f 1 | my-little-snitch remove go

**cleanup** -- the OUTDATED rules, useless because what they name no longer
exists: exactly the `cleanup?` lines of `list`, removed with `go`. Then each
`blocks?` deny, which only you can judge (a block you meant, or a leftover):
with `go` at a terminal it asks, one by one,

     >>> 7e20c4  any  deny  dl.example.org  any  anyone
        > it keeps dl.example.org blocked, which allow 51a0b3 would let through -- [r]emove it  [k]eep it (asked no more)  [s]kip (ask next time)? k
        > kept: in /var/db/root/my-little-snitch/kept, not asked again

A deny kept is recorded by its ID in `BACKUP_DIR/kept` and is no longer
marked `blocks?`; an edited rule has a new ID and is asked about again.
Without a terminal, or without `go`, the `blocks?` denies are shown and left.

**upgrade** -- the rules the newest Homebrew version of a formula lacks that
the version just before it has: exactly the rules `list` names under "is
installed". Each is the old rule with the new program, Little Snitch's
counters left out -- a deny stays a deny, a rule `allow` cannot write is
carried too, and one the old version holds twice is added once. Older
versions' rules are left as they are. Run it after `brew upgrade` (my-system-update does):

    my-little-snitch upgrade go
     >>> python@3.16 is installed; 2 rule(s) only for python@3.15
    a41c07	/opt/homebrew/Cellar/python@3.16/*/.../Python  allow  pypi.org  tcp/443  alice
    ...
     >>> added 2 rule(s)  [rules 812 -> 814]

**log** -- the connections Little Snitch counted (`littlesnitch log-traffic`):
local time, in/out, program (and `(parent ...)`, when the log names the program
it runs for), remote, protocol/port, bytes in and out, new connects (when
there were any), `DENIED n`. Each line is a sample of a
connection: bytes with no connects is traffic on an open connection, 0 bytes
is nothing moved. A PROCESS name (`aria2c`) matches every program of that
name, whatever install it is (`/usr/local`'s and `/opt/homebrew`'s); a path
matches that program, in every Homebrew version -- either as the connecting
program or the app around it. Anything else is a part of the line. Every
match ignores case, as macOS's file system does: `log python` finds the
`Python` of a Python.app.
`--denied`: only lines with a denial. `-V` adds the full path and the uid.

`--since` reaches as far back as Little Snitch keeps the log: on server, 14
months (back to 2025-08-13 on 2026-10-28, 3 million lines).

    my-little-snitch log aria2c --since 1d --denied

**watch** -- what Little Snitch denied since the last run that no deny rule
asked for, for the jobs nobody is watching. It reads the traffic history from
the last run on and the rules. A connection counts when Little Snitch denied
it and no live deny rule covers its program (or the app it runs for), remote,
port, protocol, owner and direction: an alert answered Deny, or Little Snitch
denying by itself -- a program that needs a rule from the tool that owns it.
A deny you set on purpose is never reported.

- **Where it reports:** run by the job, one line per connection, sent to
  the my-ai session `WATCH_TO` (default `watcher`) by `my-ai send --as "app
  my-little-snitch"` -- once, then again every `WATCH_REPEAT` (default `1d`)
  while it keeps happening. send puts it in the session's inbox, delivered
  when the session is idle; run by root, my-ai becomes its session user
  itself:

      my-little-snitch@server: DENIED Python -> imap.example.org:993 (owner alice, 4 denied, 15:40:12) -- no deny rule asked for it: my-little-snitch log Python --denied
      my-little-snitch@server: DENIED Python -> imap.example.org:993 (owner alice, 31 denied since 2026-11-15 15:40) -- still, no deny rule asked for it

- **A message my-ai cannot take now waits:** while the session host cannot
  be reached (my-ai's rc is not 0) it is queued, retried on every run, oldest
  first, and delivered with its time: `(queued 15:41, sent 15:47 [6 retries])`.
- **What it cannot watch, it reports too,** by the same path and as often:
  Little Snitch cannot be read, or it kept no traffic at all for
  `WATCH_SILENT` (default `1d`) -- any Mac moves traffic every minute, so an
  empty history means Little Snitch keeps none, and the watch sees nothing.
- **A connection held at an alert is not seen:** while Little Snitch holds
  it, it is not in the traffic history or Little Snitch's own log, and a
  cancelled alert leaves no row. Only a later Deny shows. The macOS log does
  show the alert, but only at Debug level, which macOS does not store: a
  `log stream --level debug` running at that moment sees Little Snitch Agent
  look up the held program by its pid (`_LSCopyMatchingApplications(...
  "pid"=<pid>)`) and build its "Connection alert" (server, 2026-11-15).
- **At a terminal** it prints what it would send, sends nothing and keeps no
  state, so the job's next run still sees it all.
- Its state -- where the last run's read ended, what it sent, the queue --
  is in `BACKUP_DIR` (`watch.*`), each file written through a temp file and a
  rename, so a sleep or a power cut leaves nothing torn. It only reads: the
  fix stays with the tool that owns the program, whose `--install` writes
  the rule.

**--install [go]** -- the watch job. The plain run checks each part and shows
it `[ ok ]` or `[FIX]`; `go` fixes them, and a second `go` finds nothing.
The job carries, after its DOCTYPE, the owner comment my-rollout reads
(`<!-- installed by my-little-snitch install (root) on <host>, ...: generated,
build <id> -->`); a job without it is rewritten, not reloaded:

- the LaunchDaemon `<LAUNCHD_PREFIX>_watch`: `my-little-snitch -Q watch` as
  it was called (the farm's link), every `WATCH_INTERVAL` seconds (default
  60), with `JOB_PATH` (launchd's own PATH would find Apple's python3), its
  output into `WATCH_LOG`;
- `BACKUP_DIR` and the folder of `WATCH_LOG`;
- the Little Snitch rule for the watch's messages where they leave the
  machine: with `WATCH_SSH_HOST` set (my-ai's session host, seen from here),
  an allow for the job's Python via ssh to it, port 22, for anyone -- my-ai
  runs the ssh as its session user, whom only my-ai knows, so the rule keeps
  no copy of that user. Where my-ai stays on the machine (`WATCH_SSH_HOST=""`,
  the session host itself) it uses no network: no rule.

      # my-little-snitch --install
      [FIX] job eu.example.my-little-snitch_watch: not installed (every 60 s, as root)
      [ ok ] state and log directories: /var/db/root/my-little-snitch, /var/log/root
      [FIX] rule: /opt/homebrew/Cellar/python@3.15/*/.../Python via APPLE/com.apple.ssh  allow  203.0.113.252  tcp/22  anyone (the watch's messages go by ssh to 203.0.113.252)
       >>> 2 to fix: my-little-snitch --install go

**--test-send** -- ONE test line to `WATCH_TO` by exactly the watch's path:
`MY_AI`, found on `JOB_PATH` only (the PATH the job runs with), then `my-ai
send`, run from `/` (my-ai, become its session user, refuses a folder that
user cannot enter -- root's own, say). It says so with my-ai's rc, and is an error when the line does not go
out -- never queued, since it is the proof that the path works. A tool in a
folder off `JOB_PATH` (`/LINKS/bin`) is named by its full path in `MY_AI`.

**diag events** -- Little Snitch's own messages (`littlesnitch log`).

## How a change is made

`littlesnitch restore-model` replaces the whole model, so each change:

1. exports the model -- the backup, `BACKUP_DIR/<local time to the microsecond>.json`
   (0600); after a change that went through, only the newest `BACKUP_KEEP`
   (default 50) stay: older ones are deleted for good, not moved to a Trash,
   which would keep the disk the limit frees -- and the line says so
2. changes a copy
3. exports again; if a rule was added, removed or edited since step 1, it
   refuses and names it: restoring would undo that. What Little Snitch
   settles by itself after a restore -- the order, counters,
   `modificationDate`, `approved`, the temporary rules -- is no change, so
   several changes in a row do not trip over each other
4. restores the copy (`-t`: Terminal access stays on)
5. exports once more; the rules must be exactly what was asked -- otherwise
   an ERROR names the backup and the command to restore it

Step 5 proves the rule was STORED, not that it MATCHES: only a connection
it lets through proves that (`log <PROCESS>` after the next run), and the
`added:` line says so.

It is NOT atomic. Steps 1-5 run under a lock against other
my-little-snitch runs (a dead run's lock is broken, and said), but Little
Snitch itself cannot be locked: a rule it makes during the restore call --
an alert answered, by you or by its 45 s auto-confirm -- is lost, and step 5
cannot see it. The backup is the remedy. The counters (`useCount`,
`lastUsed`) return to their step-1 values.

Every change ends the temporary rules (`lifetime`: `untilLogout`, ...): the
restore turns each into an expired suggestion (`origin`: `expiredTemporary`).
The change says how many first, and step 5 leaves them to Little Snitch.

## The model, as littlesnitch exports it

`rules` is a list of flat dicts:

- `process`: `path.<path without the leading />` (with `*`),
  `identifier.<TEAM>/<identifier>` (a signed program; `APPLE` for Apple's
  own), `script.<path>`, an older plain
  `/path`, or absent = any process; `via`, the program it runs through, in
  the same forms (`identifier.APPLE/com.apple.ping`,
  `path.usr/local/Cellar/pure-ftpd/*/sbin/pure-ftpd`; the plain `/path` is
  read, never written)
  (`requiresTrustedSignatureForAnyProcess`: "Require: Trusted Code Signature")
- owner: `uid` = that user's "Me", `owner: "system"` (root too: Little Snitch stores uid 0 as system), neither = anyone
- remote: `remote-domains` / `remote-hosts` / `remote-addresses`, or
  `remote: "any"` / `"local-net"`; addresses as a pattern (`203.0.113.*`)
  or a list (`203.0.113.110, 203.0.113.167`)
- `action`: allow / deny / suggestion; `direction`: absent = outgoing,
  `incoming`, or `both` (Little Snitch's factory rules)
- `ports` (`22000`, a list `32410, 32412-32414`), `protocol`, the same in
  both directions; `origin`, `creationDate`, `modificationDate`; `lifetime` for a temporary rule;
  `useCount`, `lastUsed` are Little Snitch's own counters

The traffic log is CSV: date (UTC), direction, uid, ipAddress,
remoteHostname, protocol (6 tcp, 17 udp), port, connectCount, denyCount,
byteCountIn, byteCountOut, connectingExecutable, parentAppExecutable -- the
programs as a rule names them (`path.opt/homebrew/Cellar/python@3.15/*/...`,
version folder as `*`); `log` shows and matches them as paths.

## Config

`my-little-snitch --create-config` prints it: `LITTLESNITCH`, `BACKUP_DIR`
(default `$DATA_BASE_DIR/<user>/my-little-snitch`), `BACKUP_KEEP`, `OWNER_DEFAULT`,
`PROGRAM_PATH`; for `watch` `WATCH_TO`, `WATCH_REPEAT`, `WATCH_SILENT`,
`MY_AI`, `WATCH_SSH_HOST`; for `--install` `LAUNCHD_PREFIX`,
`LAUNCHD_DAEMON_DIR`, `LAUNCHCTL`, `WATCH_INTERVAL`, `JOB_PATH`, `WATCH_LOG`
(default `$LOG_BASE_DIR/<user>/my-little-snitch.log`); `QUIET`/`VRB`/`DBG`.
A value that differs per machine (`WATCH_SSH_HOST`: empty on the session
host) goes into that machine's own file, read after the global one. Search order, first found wins:
`$MY_LITTLE_SNITCH_CONFIG`, `--config <FILE>`,
`$CONFIG_SEARCH_DIR/my-little-snitch.conf`, `$CONFIG_SEARCH_DIR/my-little-snitch`,
`~/.my-little-snitch.conf`, `/etc/my-little-snitch.conf`,
`/usr/local/etc/my-little-snitch.conf`.

**A site file, read first.** `/LINKS/default/site.conf`, when it exists, is
read before the config -- the one site path in my-little-snitch. Plain
`KEY="value"` lines, for every tool of a site, parsed and never run:
`DATA_BASE_DIR` (`BACKUP_DIR`'s default lies under it), `LOG_BASE_DIR`
(`WATCH_LOG`'s), `CONFIG_SEARCH_DIR`
(searched as above), `CONFIG_OFFER_DIR` and `CONFIG_OFFER_NOTE` (where "no
config found" offers to write one, and the note beside it -- only while
`CONFIG_SEARCH_DIR` is searched, never that directory itself). Without the
file: `/var/db`, `/var/log`, no search directory, no site offer -- it works with no
setup. There but unreadable: an error, never the fallback, which would keep
this user's state apart from everyone else's. Environment variables are
never read for these: a LaunchDaemon, `sudo` and a login shell would each
see different ones.

## Tests

`my-little-snitch --run-tests [<FILTER>]` -- TAP, against a stub
littlesnitch that keeps its model in a file and a stand-in codesign that
says what signed each program, and a site file of its own; runs as any
user, changes nothing real.
