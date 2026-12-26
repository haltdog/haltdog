# The 60-second demo

![A simulated agent stuck in a loop: without Haltdog the bill climbs to $25, with it the loop stops after three calls](media/haltdog-demo.gif)

The film shows the real dashboard, not a mock-up. The agent, its model and its costs are simulated, and one second
stands for one minute; the dashboard says so on screen. The time a check took is measured while filming, so it differs
a little from one recording to the next.

| Time | On screen | Line |
|---|---|---|
| 0:00 | Dark title | 3:12 a.m. Your coding agent is still working. It is running the same failing test, again and again. Every try costs money. |
| 0:06 | Live demo, both sides start | The same simulated agent, twice. One second here is one minute. |
| 0:10 | The right side stops, the left keeps counting | With Haltdog: stopped after 3 calls. Without it, the bill keeps climbing. |
| 0:28 | The result, and the alert as it looks on a phone | The check that stopped it took 0.92 ms. |
| 0:35 | Report cards | Show it to your team: one click makes a picture of what happened. |
| 0:40 | Download PNG is pressed | The agent's name is hidden. Prompts, commands, paths and keys are never on it. |
| 0:45 | The exported picture | This is the exported file. |
| 0:51 | Closing title | Haltdog. The sleep-safe kill switch for AI agents. `npx haltdog setup` |

## Make it again

```bash
node scripts/demo/record.mjs
```

It starts a Haltdog of its own with an empty data folder, plays the demo, presses the buttons and writes
`haltdog-demo-60s.mp4`, `haltdog-demo.gif` and the exported card to `dist/demo`. It takes about a minute and a half and
needs Node.js 18, Playwright with its Chromium, ffmpeg and `uv` (or name another command in `HALTDOG`). The lines are in
`SCRIPT` at the top of the file. Copy the GIF to `docs/media` when the look of the dashboard changes.
