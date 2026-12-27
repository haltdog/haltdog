# Haltdog in 30 seconds

You need Node.js (`npx`) or Python 3.11 or newer. No account and no API key.

## 1. Connect

```bash
npx haltdog setup
```

With Python instead: `pipx install haltdog && haltdog setup`.

It starts Haltdog at login and points the agents it finds on this computer at it (Claude Code, Codex, Cursor and
others). It copies each settings file before changing it, lists what it changed, and opens the dashboard.

Then start a new session in your agent. Sessions that were already open keep going around Haltdog until you restart
them.

Don't want it to start at login? Use `npx haltdog setup --no-service`, and start it yourself with `npx haltdog run`. Keep
it running while your agents work: they are pointed at it, so their calls fail when it is off.

## 2. See the first stop

```bash
npx haltdog demo loop
```

A simulated agent runs the same failing test again and again, once without Haltdog and once with it. The second one is
stopped after three calls, and the last lines say how long the check took and what the loop would have cost. It takes
about 20 seconds, calls no model and costs nothing.

To check your own agent, open **Connect an agent** in the dashboard and press **Send test signal** next to it. Haltdog
asks that agent's hook about a made-up `rm -rf ~/` and shows that it was refused. Nothing is run or deleted.

## 3. Put everything back

```bash
npx haltdog setup --undo
```

Your agents' settings are as they were, changes you made since are kept, and Haltdog no longer starts at login. Your
history stays in `~/.haltdog`; delete that folder to remove it too.

Next: [all of setup](../README.md#one-command-for-the-whole-computer) and [the 60-second demo](demo-60s.md).
