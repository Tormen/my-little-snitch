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
    my-little-snitch allow [go] <PROCESS> <REMOTE> [--incoming] [--port <N>|any] [--udp|--icmp] [--host|--address] [--owner <USER>|anyone|system] [--via <PROGRAM>] [--keep-denies]
    my-little-snitch allow [go] <ID>
    my-little-snitch deny  [go] <PROCESS> <REMOTE> ...
    my-little-snitch remove [go] [<ID>..]
    my-little-snitch keep [<ID>..]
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
Python is its `Python.app`, which is what connects. A signed program's rule
survives upgrades; a path rule needs `upgrade go` after one (below):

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

Little Snitch applies a rule naming a program by its path only to the file it
pinned when it first saw the program run: by its checksum (`fileHash`) or by
its code directory hash (`cdHash256`). After an upgrade the new file matches
the rule no more, so its connections are denied as `#unknown`, with no alert
on a machine nobody watches. `upgrade go` drops such a stale pin, and Little
Snitch pins the new file at its next run, as it did after `allow`.

`#unknown` has a second source that no rule fixes: a process still running
from a file an upgrade deleted (a cask's old version folder). Its connections
are denied until it is restarted; `upgrade` then finds no stale pin (Learned,
2026-12-17). A third source is an isolated incoming flow on a short-lived
chrooted daemon worker (`dovecot/imap-login`, `service_count = 1`): logged as
`#unknown` with `DENIED 1`, `connectCount = 0`, 0 bytes, and 0 stale pins while
normal traffic keeps flowing under existing allow rules (Learned, 2026-12-25).

REMOTE is a domain (and its hosts), a host with `--host`, addresses with
`--address` -- one, a pattern (`203.0.113.*`) or a list (`a, b`, as
Little Snitch writes one; it stores the list sorted, so a list's order makes
no other rule) -- `any`, or `local-net`: one kind per rule, a mix is refused. `--port`
defaults to 443 (tcp), `--owner` to `OWNER_DEFAULT`. `--udp` makes it a udp rule; it
needs `--port` (dns is 53), since 443 is tcp's default. `--icmp` makes it an
icmp rule (ping) and takes no `--port`. A rule that is already
there is said, never doubled. `added:` and `already there:` open with the
rule's ID as `list` shows it, read back from Little Snitch: `remove go <ID>`
undoes the allow.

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
Little Snitch does apply there (my-mail's terminal run, 2026-11-15).
It lets through nothing the program's own rule does not. A signed program,
`any`, a script and a rule with `--via` get none. A rule already there
without its twin gets the twin, so a tool's `--install` run again adds what
an older version left out:

    my-little-snitch allow go python3 imap.example.org --port 993
     >>> added: 7c02be  any via /opt/homebrew/Cellar/python@3.15/*/.../Python  allow  imap.example.org  tcp/993  alice   (Python is not signed: run from a terminal, it is '<terminal> via Python' to Little Snitch, ...)
     >>> added: e41f90  /opt/homebrew/Cellar/python@3.15/*/.../Python  allow  imap.example.org  tcp/993  alice  [rules 812 -> 814]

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
     >>> added: 5ab3d7  /opt/homebrew/Cellar/aria2/*/bin/aria2c  allow  example.org  tcp/443  alice  [rules 812 -> 812]
        > removed 1 deny(s); all of it is in /var/db/root/my-little-snitch/2026-11-07_141502.json

A deny for a part of the allow's remote -- a host of the allowed domain, or
an address the allowed host resolves to -- wins there, and may be meant: it
is left, and said with the line that removes it. A deny the allow wins over
(any process, a wider port range) is left; `-V` names it. `deny` never
removes an allow. An allow already there still loses the denies that beat it.

`--keep-denies` is for a caller that must not undo a block (a tool's
`--install`): when the change would remove a deny, `allow` refuses it, with
`go` or without. Nothing is written, the exit is 1, and the error names each
such deny. The temporary rules end as with every change (below), and are no
reason to refuse:

    my-little-snitch allow go aria2c example.org --keep-denies
     >>> would remove 1d8939: /opt/homebrew/Cellar/aria2/*/bin/aria2c  deny  example.org  tcp/443  alice
        > it wins over this allow: the same program, server, port and owner, and a deny beats an allow
    ERROR 00081 [1]: allow --keep-denies: refused, nothing written -- it would remove deny 1d8939

`allow go <ID>`, the ID of a deny, turns that deny into the same rule as an
allow: same program, remote, port, protocol, owner, direction and Priority,
and the deny removed in the same change.

**remove** -- by ID, as arguments or one per line on stdin:

    my-little-snitch list python@3.10 | cut -f 1 | my-little-snitch remove go

**keep** -- denies you mean, by ID as for `remove`: neither `cleanup` nor
`watch` asks about them again. It changes no rule, so it takes no `go`.

    my-little-snitch keep 7e20c4
     >>> kept: 7e20c4  any  deny  dl.example.org  any  anyone
        > in /var/db/root/my-little-snitch/kept, not asked about again -- until its line there is deleted

**cleanup** -- the OUTDATED rules, useless because what they name no longer
exists: exactly the `cleanup?` lines of `list`, removed with `go`. Then each
`blocks?` deny, which only you can judge (a block you meant, or a leftover):
with `go` at a terminal it asks, one by one,

     >>> 7e20c4  any  deny  dl.example.org  any  anyone
        > it keeps dl.example.org blocked, which allow 51a0b3 would let through -- [r]emove it  [k]eep it (asked no more)  [s]kip (ask next time)? k
        > kept: in /var/db/root/my-little-snitch/kept, not asked again

A deny kept -- here or by `keep` -- is recorded by its ID in
`BACKUP_DIR/kept` and is no longer marked `blocks?`; an edited rule has a new
ID and is asked about again. What Little Snitch writes into a rule by itself
(its counters, `modificationDate`, `approved`) leaves the ID as it is.
Without a terminal, or without `go`, the `blocks?` denies are shown and left.

**upgrade** -- two things a brew upgrade leaves behind. The rules the newest
Homebrew version of a formula lacks that the version just before it has:
exactly the rules `list` names under "is installed". Each is the old rule
with the new program, Little Snitch's counters left out -- a deny stays a
deny, a rule `allow` cannot write is carried too, and one the old version
holds twice is added once. Older versions' rules are left as they are. And
the stale pins (above): each pin of an installed file whose file has another
identity now. A type of pin counts only while at least one of its pins
matches its file; otherwise its stale pins are named and left. Run it after
`brew upgrade` (my-system-update does):

    my-little-snitch upgrade go
     >>> python@3.16 is installed; 2 rule(s) only for python@3.15
    a41c07	/opt/homebrew/Cellar/python@3.16/*/.../Python  allow  pypi.org  tcp/443  alice
    ...
    stale pin	/opt/homebrew/Cellar/syncthing/*/bin/syncthing  fileHash b1fa3e0, the file now 4275bd7
     >>> 1 stale pin(s): a path rule matches only the file Little Snitch pinned  [pins matching their file: cdHash256 9, fileHash 14]
     >>> added 2 rule(s)  [rules 812 -> 814]; dropped 1 stale pin(s): Little Snitch pins the file there at its next run

**log** -- the connections Little Snitch counted (`littlesnitch log-traffic`):
local time, in/out, program (and `(parent ...)`, when the log names the program
it runs for), remote, protocol/port, bytes in and out, new connects (when
there were any), `DENIED n`. Each line is a sample of a
connection: bytes with no connects is traffic on an open connection, 0 bytes
is nothing moved. A PROCESS name (`aria2c`) matches every program of that
name, whatever install it is (`/usr/local`'s and `/opt/homebrew`'s); a path
matches that program, in every Homebrew version -- either as the connecting
program or the app around it. Anything else (`tcp/22`) is a part of the line. Every
match ignores case, as macOS's file system does: `log python` finds the
`Python` of a Python.app.
`--denied`: only lines with a denial. `-V` adds the full path and the uid.

`--since` reaches as far back as Little Snitch keeps the log: on one Mac, 14
months (back to 2025-08-13 on 2026-10-28, 3 million lines).

    my-little-snitch log aria2c --since 1d --denied

**watch** -- what Little Snitch denied since the last run that no deny rule
asked for, for the jobs nobody is watching. It reads the traffic history from
the last run on and the rules. A connection counts when Little Snitch denied
it and no deny rule covers its program (or the app it runs for), remote,
port, protocol, owner and direction: an alert answered Deny, or Little Snitch
denying by itself -- a program that needs a rule from the tool that owns it.
What a deny you set refuses is not reported as such, only asked about once
when it is a lot (below) -- even when that deny was removed before the watch
ran: a deny in a change's backup dated at or after the denial counts as a
live one does (a probe that denies, connects and removes the deny within
seconds). An allow that covers it is named instead, with its date:
one older than the denial means the rule was there and Little Snitch denied
all the same, so no tool lacks a rule; one written after the denial is the
rule it lacked, there now, and the denial is not reported. Owner `system`
covers root and the daemons, uids below 500 (macOS's login users start at 501).
A program Little Snitch did not identify (`#unknown`) is covered by no rule
-- a stale pin or a deleted file (above) -- and is reported as such.

- **Where it reports:** run by the job, one line per connection, sent by the
  command `WATCH_SEND`, the line added as its last word (default `my-ai send
  py/my-little-snitch --type bugfix --as 'app my-little-snitch'`: this tool's
  own session, which finds the tool that should have written the rule) --
  once, then again every `WATCH_REPEAT` (default `1d`) while it keeps
  happening. send puts it in the session's inbox, delivered
  when the session is idle; run by root, my-ai becomes its session user
  itself:

      my-little-snitch@server: DENIED Python -> imap.example.org:993 (owner alice, 4 denied, 15:40:12) -- no deny rule asked for it: my-little-snitch log Python --denied
      my-little-snitch@server: DENIED Python -> imap.example.org:993 (owner alice, 31 denied since 2026-11-15 15:40) -- still, no deny rule asked for it
      my-little-snitch@server: DENIED ssh (parent Python) -> 192.0.2.10:22 (owner root, 1 denied, 07:17:00) -- allow 9c5e4d of 2026-12-01 11:00 covers it, yet Little Snitch denied it: my-little-snitch log ssh --denied
      my-little-snitch@server: DENIED #unknown (parent Installer) -> self.events.data.microsoft.com:443 (owner root, 8 denied, 15:08:50) -- Little Snitch did not identify its program, so no rule applies: its file no longer matches a rule's pin ('my-little-snitch upgrade' drops the pin) or was deleted while it ran (until it restarts): my-little-snitch log '#unknown' --denied

- **A message my-ai cannot take now waits:** while the session host cannot
  be reached (my-ai's rc is not 0) it is queued, retried on every run, oldest
  first, and delivered with its time: `(queued 15:41, sent 15:47 [6 retries])`.
  A time in a line names its date when it is not the day the line is sent:
  `(..., 1 denied, 2026-12-08 17:42:48) ... (queued 2026-12-08 17:43, sent 18:06 [0 retries])`.
  A send that has not ended after 600 s is stopped and counts as not sent
  (`no answer within 600 s, stopped -- it may still have delivered`): it may
  have delivered all the same, and then its line arrives twice. my-ai as root
  has taken up to 153 s.
- **A deny that refuses a lot is asked about once:** 1000 refusals within 12
  hours, in at least 6 of them, are a program that goes on trying while a
  deny stops it -- meant, or not. The job then files one task for a person, by
  `WATCH_TASK_ADD`, with both answers ready to run:

      @server as root, say once whether com.apple.nsurlsessiond may reach example.org (tcp/443): your deny rule refused it 6332 times in the last 12 hours
      - let it through: my-little-snitch allow go 4c81fe
      - meant: my-little-snitch keep 4c81fe
      Why: it goes on trying while it is refused. The first turns this deny into an allow; a deny that is meant stays and is never asked about again.

  While the task is open no run files a second one; the run after either
  answer closes it, by `WATCH_TASK_DONE`. A task that could not be filed or
  closed is tried again by the next run. A refusal several denies cover
  counts for the one Little Snitch prefers. The two commands are the config's,
  both or neither, empty (no such task) by default; what they must do:
  - `WATCH_TASK_ADD` gets `--done-when <check> <text>` as its last words, the
    text of several lines as above, and exits 0 once the task is filed,
    printing its stamp as `[YYYY-MM-DD_HHMM.SS]`. Without a stamp the task is
    not filed again either, and the log says to close it by hand.
  - `WATCH_TASK_DONE` gets `--showed <what was seen> <stamp>` and exits 0 once
    that task is closed, 3 when it is there no more.
- **What it cannot watch, it reports too,** by the same path and as often:
  Little Snitch cannot be read, or it kept no traffic at all for
  `WATCH_SILENT` (default `1d`) -- any Mac moves traffic every minute, so an
  empty history means Little Snitch keeps none, and the watch sees nothing.
- **A run that dies is sent too** -- ERROR 00070 or 00071, which the job's
  log alone shows nobody: once per failure (the same ERROR in the same step
  again sends nothing; another one is sent), and the next run that does not
  die sends that it recovered, with the count. The same holds for `held`,
  whose run ends only with its stream:

      my-little-snitch@server: watch failed -- ERROR 00071 [70]: unexpected IndexError while matching the denied connections against the rules -- the trace: /tmp/my-little-snitch.2026-12-17_143346.49754.trace
      my-little-snitch@server: watch recovered -- 1312 run(s) failed since 2026-11-30 15:48:02: ERROR 00071 [70]: unexpected IndexError while matching the denied connections against the rules
- **A program deleted since its denial** is still matched by a deny rule
  naming its code identity: codesign reads nothing of a file no longer there,
  so the watch keeps each signed program's identity it read (`watch.identities`)
  and goes by that one -- denials read after an app moved or upgraded away,
  as after a run of failures. A deleted program no run ever read stays
  reported.
- **A connection held at an alert is not seen here:** while Little Snitch
  holds it, it is not in the traffic history or Little Snitch's own log, and
  a cancelled alert leaves no row. `held` sees it.
- **At a terminal** it prints what it would send, sends nothing and keeps no
  state, so the job's next run still sees it all.
- Its state -- where the last run's read ended, what it sent, the queue, the
  refusals of the last 12 hours, the open tasks --
  is in `BACKUP_DIR` (`watch.*`), each file written through a temp file and a
  rename, so a sleep or a power cut leaves nothing torn. It changes no rule: the
  fix stays with the tool that owns the program, whose `--install` writes
  the rule.

**held** -- each connection Little Snitch holds at an alert, while the alert
waits: the one thing `watch` cannot see. The alert shows in the macOS log
only at Debug level, which macOS does not store, so `held` keeps one `log
stream --level debug` on Little Snitch Agent running (`APPLE_LOG`, default
`/usr/bin/log`), as root. When an alert
opens, the Agent looks the held program up by its pid
(`_LSCopyMatchingApplications(... "pid"=<pid>)`) and, 0.1 to 0.5 s later,
shows the alert's panel (`LSAEventForwardingPanel`, `LSAConnectionAlertPanel`).
`held` names the program by that pid, its connections by `lsof` (`LSOF`,
default `/usr/sbin/lsof`) and, run by the job, sends it once by `WATCH_SEND`
-- the same path, queue and lock as `watch`:

    my-little-snitch@server: HELD curl (pid 76165) at an alert since 13:16:38 -- out tcp 104.20.26.136:443 -- needs a rule from the tool that owns it

- **Only a lookup an alert's panel accompanies** within 2 s (before or after)
  counts: the Agent looks other programs up too, and those are no alert.
- **An alert's panel with no pid lookup** before or within 2 s after it is
  still sent, as `? (no pid logged)` -- the Agent does not always log a pid
  lookup for an alert (Learned, 2026-12-21):

    my-little-snitch@server: HELD ? (no pid logged) at an alert since 02:00:22 -- alert panel opened with no pid lookup -- needs a rule from the tool that owns it

- **30 s grace for interactive alerts:** program name and `lsof` connections
  are captured immediately when the alert panel opens, then held for 30 s.
  If the alert is answered or closed at the screen within 30 s (Little Snitch
  Agent logs `agent connection cancelled`, `LSAConnectionAlertPanel ... ordered
  out`, or `PostHideProcess`), it is dropped silently; unattended alerts still
  fire within 30 s with the program and sockets captured at open (even if the
  held process times out before the 30 s passes).

- **A connection** is `out` or `in`, its protocol and the remote address and
  port: Little Snitch holds it after the handshake, so `lsof` sees it
  established. `in` is a connection on a port the program listens on --
  derived, not yet seen at an incoming alert. `no connection seen by lsof`
  when there is none.
- A program gone by the time it is looked up is `?`; the same pid and
  program is sent once per `WATCH_REPEAT` while the stream runs.
- **When the stream ends** `held` fails (ERROR 00073, with `log`'s last
  line) and sends `cannot watch alerts -- <why>`, once per `WATCH_REPEAT`;
  launchd starts it again, at most once per `WATCH_INTERVAL`.
- **At a terminal** it prints the lines and sends nothing.

**--install [go]** -- the two jobs. The plain run checks each part and shows
it `[ ok ]` or `[FIX]`; `go` fixes them, and a second `go` finds nothing.
Each job carries, after its DOCTYPE, the owner comment my-rollout reads
(`<!-- installed by my-little-snitch install (root) on <host>, ...: generated,
build <id> -->`); a job without it is rewritten, not reloaded:

- the LaunchDaemon `<LAUNCHD_PREFIX>_watch`: `my-little-snitch -Q watch
  --cpu-budget` as it was called (the farm's link), every `WATCH_INTERVAL`
  seconds (default 60), with `JOB_PATH` (launchd's own PATH would find Apple's
  python3), its output into `WATCH_LOG`;
- the LaunchDaemon `<LAUNCHD_PREFIX>_held`: `my-little-snitch -Q held
  --cpu-budget`, kept running (started again at most once per
  `WATCH_INTERVAL`), with the same `JOB_PATH` and `WATCH_LOG`;
- `BACKUP_DIR` and the folder of `WATCH_LOG`;
- the Little Snitch rule for the watch's messages where they leave the
  machine: with `WATCH_SSH_HOST` set (my-ai's session host, seen from here),
  an allow for the job's Python via ssh to it, port 22, for anyone -- my-ai
  runs the ssh as its session user, whom only my-ai knows, so the rule keeps
  no copy of that user. Where my-ai stays on the machine (`WATCH_SSH_HOST=""`,
  the session host itself) it uses no network: no rule.

`--cpu-budget` makes a job wait in my-load's CPU budget: once `MY_LOAD budget`
answers, the job becomes, in the same pid, `MY_LOAD run --cores 0 --priority 9
"my-little-snitch watch" -- my-little-snitch ... watch` (`held` alike), which
waits only while the budget is overrun or a run of priority 9 or more is ahead,
never behind a test suite that merely asked first; `my-load budget -V` lists
it while it runs. A my-load that is not found or does not answer starts the
job at once with a WARNING in `WATCH_LOG`: a broken my-load never stops the
watch. `MY_LOAD=""` writes the jobs without the flag.

      # my-little-snitch --install
      [ ok ] job eu.example.my-little-snitch_watch: every 60 s, as root
      [FIX] job eu.example.my-little-snitch_held: not installed (kept running, as root)
      [ ok ] state and log directories: /var/db/root/my-little-snitch, /var/log/root
      [FIX] rule: /opt/homebrew/Cellar/python@3.15/*/.../Python via APPLE/com.apple.ssh  allow  203.0.113.252  tcp/22  anyone (the watch's messages go by ssh to 203.0.113.252)
       >>> 2 to fix: my-little-snitch --install go

**--test-send** -- ONE test line by exactly the watch's path: `WATCH_SEND`,
its first word found on `JOB_PATH` only (the PATH the job runs with), run
from `/` (my-ai, become its session user, refuses a folder that user cannot
enter -- root's own, say). It says so with the command's rc, and is an error
when the line does not go out -- never queued, since it is the proof that the
path works. A program in a folder off `JOB_PATH` (a site's own bin) is named by
its full path as `WATCH_SEND`'s first word.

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
`PROGRAM_PATH`; for `watch` `WATCH_SEND`, `WATCH_REPEAT`, `WATCH_SILENT`,
`WATCH_SSH_HOST`, `WATCH_TASK_ADD`, `WATCH_TASK_DONE`; for `held` `APPLE_LOG`, `LSOF`; for `--install` `LAUNCHD_PREFIX`,
`LAUNCHD_DAEMON_DIR`, `LAUNCHCTL`, `WATCH_INTERVAL`, `JOB_PATH`, `WATCH_LOG`
(default `$LOG_BASE_DIR/<user>/my-little-snitch.log`), `MY_LOAD` (default
`my-load`, found on `JOB_PATH`); `QUIET`/`VRB`/`DBG`.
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
user, changes nothing real. `private_terms` refuses, in the files this
repository carries, any term listed in a `private-terms.local` beside the
source (one a line, `#` a comment); without that file it skips.

A commit runs only the tests its change needs: `my-rollout gate` picks them
from `--run-tests --list` (`<title> TAB <function>` a test) and runs them by
`--run-tests --titles <FILE>` (a title a line; one no test has fails the
run). The titles starting `the suite:` read the source only and run in every
gated run; `my-little-snitch.tests.links` ties a test to what it reaches
without naming it (my-rollout's README, "A tool adopts the commit gate").

## Learned

### 2026-12-30 00:34  #FROM:`log show --info`, `log show --debug`, `littlesnitch export-model`, and `my-little-snitch -V log` on one Mac (1.18, look step 821790 @fad5079af1)

- Fifteen consecutive interactive connection alerts for a newly launched GUI
  app (`00:27:46..00:33:46`, 15 `origin=alert` rules created) each logged
  `E  ... Warning: -[NSWindow makeKeyWindow] called on
  <Little_Snitch_Agent.LSAEventForwardingPanel: ...> windowNumber=14d` with
  zero `"pid"=` lookups (even in `log show --debug --info` 6 minutes later,
  `00:27:58..00:28:12`). Only the alert after an idle gap (`00:32:26.700`)
  also logged `I  ... Window <LSAConnectionAlertPanel ...> ordered front`;
  chained alerts advancing from the previous click logged
  `LSAEventForwardingPanel` alone ~350–410 ms after
  `agent connection cancelled`.
- Twelve alerts answered in 2–6 s were dropped within `ALERT_GRACE` (30 s);
  three answered in 38.7 s (`00:28:02` -> `00:28:41`), 92.8 s (`00:28:46` ->
  `00:30:19`), and 48.1 s (`00:32:26` -> `00:33:15`) crossed `ALERT_GRACE`
  and fired `HELD ? (no pid logged)`.
- `log show --info` retains `E`/`I`/`A` lines only briefly: running 6 minutes
  after the alert captured 1719 lines, whereas running 8 hours later in look
  step `91df86` returned only 3 `Df` lines.

### 2026-12-29 04:47  #FROM:`log show --info`, `littlesnitch export-model`, and `my-little-snitch -V log` (1.18, look step 91df86 @b7c6ed6181)

- After a `HELD ? (no pid logged)` alert at `18:00:12` on 2026-12-27,
  the retained Agent log had no PID lookup or dismissal marker. The nearby
  `New connection … secondary` line came from SkyLight and carried no
  network process or endpoint. The export held zero rules created or
  modified from 17:59 through the look. The alert's program and outcome
  remain unknown.
- The traffic log separately recorded two outbound `nc` denials with a
  Python parent on `tcp/22` at `18:03:10` and `18:03:40`. Neither record
  identifies the connection held at `18:00:12`.

### 2026-12-26 10:02  #FROM:`littlesnitch log-traffic` (12 h), `my-little-snitch list codex`, `log show --info` and Codex's `config.toml` on one Mac (look step ed0794)

- `HELD codex ... out tcp 185.199.110.153:443 (x2), 127.0.0.1:<port>`: a
  `185.199.108-111.153` address is GitHub Pages, shared by many sites, so
  `held`'s line does not name the host. `log-traffic` does: every codex row
  at a `.153` address had the host `formulae.brew.sh`.
- Codex 0.180.0 asks `formulae.brew.sh` for a newer version at its start
  unless `check_for_update_on_startup = false` stands in the `config.toml` of
  its `CODEX_HOME`: a setting per home, so a new home starts with the check on.
- No rule of codex's names `formulae.brew.sh`; its rows carried no denial
  (`denyCount` 0, 0 bytes in, 352 out).

Inferred: the held process was a Codex started in a fresh `CODEX_HOME` (its
start and the alert lie within a second; no log ties the pid to its home).
The fix is the setting in each new home, not an allow rule.

### 2026-12-25 01:36  #FROM:`littlesnitch log-traffic` (30 d), `littlesnitch export-model`, `my-little-snitch upgrade`, `codesign -dvv` and dovecot logs on one Mac (look steps f6a4f1, e84aaf, 61eb7e)

- Across 30 days (1,403,202 traffic rows), 4 isolated incoming `tcp/143` or
  `tcp/993` rows landed as `in #unknown`, `uid 227` (`_dovenull`),
  `connectCount = 0`, `denyCount = 1`, `byteCountIn = 0`, `byteCountOut = 0`
  (one on 2026-12-06, three on 2026-12-24/25 across distinct client IPs/ports).
- All three dovecot binaries (`sbin/dovecot`, `libexec/dovecot/imap-login`,
  `libexec/dovecot/imap`) were unchanged on disk (ad-hoc linker-signed),
  `upgrade` reported 0 stale pins, and `export-model` held valid incoming allow
  rules (`owner: system`) for both `sbin/dovecot` (`useCount` 332 / 4074) and
  `imap-login` (`useCount` 2 / 49) with no `codeRequirements` pin for them.
- Over a 3 h sample (42,266 rows), 99.8% of incoming `tcp/143` and `tcp/993`
  traffic was attributed to `kernel` or `sbin/dovecot` (`uid 0`), and at
  `00:41:11` the single `#unknown` row fell in the exact second two IDLE IMAP
  sessions from that client disconnected. Inferred cause: when a short-lived
  chrooted `imap-login` worker (`_dovenull`, `service_count = 1`) exits before
  Little Snitch resolves its path, the flow is logged as `#unknown` and denied;
  no rule or pin change fixes it, and normal sessions continue unaffected.

### 2026-12-22 01:20  #FROM:`log show --info` on Little Snitch Agent and `my-little-snitch -V log` on one Mac (look steps 4046e3 and 4e0197)

- Five consecutive real connection alerts in 65 s (`01:10:42.376`,
  `01:10:50.137`, `01:11:32.221`, `01:11:38.400`, `01:11:43.356`) each logged
  `E  ... Warning: -[NSWindow makeKeyWindow] called on
  <Little_Snitch_Agent.LSAEventForwardingPanel: ...> windowNumber=14d` with
  no `"pid"=` lookup (`my-little-snitch 1.15` reported each as `HELD ? (no
  pid logged)` after 2 s).
- On every one of the five alerts, the user clicked Allow 3.1–6.8 s later
  (`trackMouse send action on mouseUp`), and 15–25 ms after the final click
  `Little Snitch Agent` logged
  `[com.apple.UIIntelligenceSupport:xpc] agent connection cancelled (details:
  Session manually canceled)` (`xpc_connection_cancel()`), immediately
  followed by the allowed traffic in `log-traffic`.

### 2026-12-21 13:42  #FROM:`littlesnitch --help` (Version 7.0, build 8100), `littlesnitch export-model`, `Little Snitch.app` & `Little Snitch Agent.app` `Info.plist` and `Settings.strings` on one Mac (look step a19d83)

- **Closing/cancelling alerts programmatically is not supported safely in Little Snitch 7.0:**
  - `littlesnitch` exposes 14 subcommands (`capture-traffic`, `debug-categories`,
    `export-model`, `list-preferences`, `log`, `log-traffic`, `profile`,
    `read-preference`, `recrypt-config`, `restore-model`, `restrictions`,
    `rulegroup`, `update-rule-groups`, `write-preference`); none lists,
    inspects, or cancels open connection alerts.
  - Neither `Little Snitch.app` nor `Little Snitch Agent.app` ships an
    AppleScript dictionary (`.sdef` or `NSAppleScriptEnabled`).
  - Accessibility / GUI scripting is blocked by Little Snitch by default
    (`allowGUIScripting: 0` in `export-model`), and `Settings.strings` /
    `SimulatedInputIgnored.strings` warn that enabling GUI scripting lets
    remote/scripted processes control Little Snitch (e.g., clicking Allow on
    any alert); clicking `Cancel...` on a terminated-process alert also opens
    a second confirmation sheet when multiple terminated alerts are queued.
  - Built-in `confirmAutomatically` (default `0`, 45 s delay) applies to live
    alerts too and, per `Settings.strings`, automatically **denies**
    processes without a valid code signature regardless of the configured
    action.

### 2026-12-21 13:36  #FROM:`log show --info` on Little Snitch Agent and `littlesnitch log-traffic` on one Mac (look step a3ef6c)

- Dismissing an already-open alert panel (clicking `Cancel...` and its
  confirmation sheet at `13:30:54.718` and `13:30:56.797`, followed by
  `PostHideProcess`) emitted AppKit Debug (`Db`) events mentioning the alert
  panel classes, with zero Error `LSAEventForwardingPanel`, zero Info
  `LSAConnectionAlertPanel ... ordered front`, and zero new held or denied
  connections.
- `_ALERT_PANEL` therefore matches only Error-level `LSAEventForwardingPanel`
  or Info-level `LSAConnectionAlertPanel.*ordered front`, ignoring Debug
  click/sheet chatter and close (`ordered out`) lines.

### 2026-12-21 11:32  #FROM:`log show` on Little Snitch Agent and `my-little-snitch held` state on one Mac (look steps 35127f and 875f86)

- At `02:00:22.373`, Little Snitch Agent emitted the Error line
  `LSAEventForwardingPanel` while holding Homebrew Python connections to a
  local port for ~8h45m; `my-little-snitch -Q held` and its `log stream
  --level debug` child had been running continuously for 3.5 days (CPU time
  advancing, live stream delivering 308 lines in 3 s, queue empty, no error),
  yet no `HELD` line was sent.
- `cmd_held` previously dropped any `_ALERT_PANEL` line whose `looked` map
  held no `"pid"=` lookup within the preceding 2 s. Little Snitch Agent does
  not always log a `"pid"=` lookup within 2 s before `LSAEventForwardingPanel`,
  so `held` now waits up to 2 s for a late lookup and otherwise reports
  `HELD ? (no pid logged)` rather than dropping the alert silently.

### 2026-12-20 15:09  #FROM:`my-little-snitch watch` (1.12) on one Mac, its line as sent

- `DENIED #unknown (parent Installer) -> self.events.data.microsoft.com:443
  (owner root, 8 denied, 15:08:50)`, while an allow of 2024-02-21 matched the
  connection's parent, remote and port: Little Snitch denied it all the same.
  With the syncthing (stale pin) and codex (deleted file) cases below: no rule
  applies to an `#unknown` program. An installer's child fits the deleted
  file (my inference: a package script run from a folder removed after it).

### 2026-12-17 15:00  #FROM:`my-little-snitch list codex`, `log '#unknown' --denied --since 6d` and `upgrade` on one Mac, look steps 6b1388 and 28172d @bd98f9d46c; codex's own log `~/.codex/logs_2.sqlite`

- `#unknown (parent <Python>) -> chatgpt.com:443`, denied: 19516 log lines from
  2026-12-12 15:16 to 2026-12-16 00:25:00, then none.
- codex's rules name it by code identity (`2DC432GLL2/codex`, no pin);
  `upgrade` found 0 stale pins (8 pins matching their file).
- codex's log: one process, run from `Caskroom/codex/0.175.0` (a folder the
  cask's upgrade to 0.177.1 had removed by 2026-12-12 01:45), failed every
  request to chatgpt.com from the 12th to its end at 2026-12-16 00:25:36;
  the same thread resumed on 0.177.4 at 00:26:05 succeeded. Processes of
  other versions succeeded throughout.

My inference, not proven: Little Snitch identifies a process by its file, so a
process whose file is gone is `#unknown` at its next new connection, and the
13 h before the first denial were a connection kept open. Against it: another
codex process still succeeded 5 h after its own version folder went (the
same keep-alive would explain it).

### 2026-12-09 14:43  #FROM:`lsof -a -n -P -p <pid> -i` on one Mac, a program held at a provoked alert, a look step's log @5f3c57b18

While the alert waited, the held program's socket was ESTABLISHED, not
SYN_SENT: Little Snitch holds a connection after the TCP handshake. lsof named
it alike at 3 s and at 15 s, `TCP <local>:63742->104.20.26.136:443
(ESTABLISHED)`. Two programs at no alert (syncthing, Little Snitch Agent)
listed no internet socket.

### 2026-12-09 14:36  #FROM:`log stream --level debug` across one provoked alert, Little Snitch 6.6 (look step 143146's log @96dc5b155)

One unattended alert (one Mac, 2026-12-09 14:33:26-14:34:06: a never-seen copy of curl to example.org:443, held
20 s, then killed), under `log stream --level debug` on `process == "Little Snitch Agent"`, 3189 lines:

- 14:33:37.064 the Agent's pid lookup, naming the held pid -- the one pid lookup in the 40 s;
- 14:33:37.542 `LSAEventForwardingPanel` (Error) and `LSAConnectionAlertPanel ... ordered front` (Info);
- no line from Little Snitch's own subsystem; no line names the connection's direction, remote or port, and
  most values are `<private>`. The stream cannot name the held connection.

### 2026-12-09 06:20  #FROM:`littlesnitch export-model` on one Mac (Little Snitch 6.6), a look step's log @3f98eeb37

The model holds, beside `rules`, a table of pins: `"path.<...>"` or
`"script.<...>"` -> `{"codeIdentifier": <hex>, "type": "fileHash" | "cdHash256"}`
(a 64-hex `fileHash`, a 40-hex `cdHash256`), and the reverse,
`"SHA256/<hex>"` -> the same process. The two tables' own names were not
seen. A rule `allow` wrote through `restore-model` without a pin was pinned
by Little Snitch at the program's first run. After `brew upgrade syncthing`
the rule's pin (`fileHash b1fa3e0`) no longer matched the new file (its
SHA-256 `4275bd7`), and every incoming connection to it was logged as
`#unknown`, denied.

### 2026-11-28 16:07  #FROM:`log stream --level debug` for an hour with no alert (the run's log @40df4397f)

An hour with no alert (one Mac, 2026-11-16 from 18:01, 3603 s), under one
`log stream --level debug` on `process == "Little Snitch Agent"`:

- 37687 lines (7.2 MB): none a pid lookup (`"pid"=`), none an
  `LSAEventForwardingPanel` line; `log show` over the same hour found no
  stored panel line either.
- Cost: `log stream` 1.4 s CPU and 2896 KB resident; the Agent +17.7 s CPU
  and logd +10.2 s, both including what they use with no stream running
  (not measured apart).

### 2026-11-28 16:07  #FROM:`log stream --level debug` across one provoked alert (the run's log @9febae796)

One alert, provoked and cancelled (one Mac, 2026-11-16 13:15-13:17, 100 s: a
never-seen copy of curl, started 13:16:38 and held), under the same stream:

- the 60 s before the program started: no catch;
- 13:16:38.972 the Agent's pid lookup, at Debug level, naming pid 76165
  while the program still ran;
- 13:16:39.105 the `LSAEventForwardingPanel` line, at Error level; `log
  show` found it stored afterwards (13:16:39.101). It names no program.
- Cost: `log stream` 0.1 s CPU and 3248 KB resident; the Agent +0.8 s CPU,
  logd +0.3 s; 1616 lines.

What follows: both signs came with the one alert seen and with nothing else
in an hour, so either can carry a watch for held connections -- the pid
lookup only for a stream running at that moment, the panel line for a later
`log show` too. One alert is the whole sample: that EVERY alert writes them
is not proven.
