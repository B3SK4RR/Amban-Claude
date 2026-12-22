# amban2

Give it one IP. It scans, reads what comes back, and chases every lead until there's nothing left to chase.

It does the pre-auth half: ports, services, web, DNS, SMB, LDAP, SNMP, loot lying around. The second something needs creds or a shell, it writes that down and leaves it to you.

![A hunt running in the TUI](docs/media/hunt.gif)

## Get it

```bash
git clone https://github.com/B3SK4RR/amban2.git
cd amban2
./install.sh
```

Asks for sudo once, then it's hands off: builds `beskar` and grabs nmap, nuclei, netexec, ffuf and the rest of the crew at their newest versions. Made for Kali, happy on Parrot. First run is a big download, so go touch grass.

Update everything later with `beskar update` and `beskar doctor --heal`. Tool acting weird? `beskar doctor`.

## Use it

```bash
beskar 10.0.0.5                      # asks: loud or stealth?
beskar 10.0.0.5 --scope 10.0.0.0/24  # what it may touch
beskar 10.0.0.5 --stealth            # slow, quiet, one tool at a time
beskar --resume 3                    # rage quit? pick it back up
beskar show 10.0.0.5                 # the report
```

In the TUI: `a` / `d` approve or decline, `g` chase graph, `M` network map, `?` everything else. Got tmux? Running tools get their own live panes. It fills whatever screen it's on and gives it back when you quit, `--windowed` if you'd rather not. No TUI? `--plain`.

![The chase graph and the network map](docs/media/graph.gif)

## How it thinks

Everything it learns is a fact. Facts trigger lanes (one tool, one job). Lanes find more facts. Repeat until dry.

- **Stays in scope.** CDNs, SaaS and random subnets wait for your OK.
- **Remembers.** Same target three months later? It knows, and `beskar diff` shows what moved.
- **Plays nice.** No brute force, no DoS. Loud tries a few vendor default logins (10 max). nuclei can fuzz and write stuff, so it asks you first.
- **Fixes itself.** Missing or broken tool? It sorts it out and keeps hunting.

Want your own lane? Drop a TOML in `~/.config/beskar/lanes.d/`. Steal the format from [`lanes/default.toml`](lanes/default.toml).

Running a local LLM? Point `BESKAR_LLM_URL` at it and it pitches ideas for the weird services. You approve every one.

![Findings, and the evidence behind one](docs/media/findings.gif)

## Don't be that guy

Only hunt what you own or have written permission to test.

[MIT](LICENSE), by B3SK4R.
