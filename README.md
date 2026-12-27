# Backpack

One folder that Claude Code, Codex and your other agents all share. It lives in a cloud you already own.

Your files stay normal files, on your disk and in your cloud. Open them on your phone, search them with grep, or stop using Backpack tomorrow and keep everything.

It's one Python file with no dependencies. Mac and Linux, Python 3.9 or newer.

## Set it up

```
pipx install git+https://github.com/K4yv0n/backpack
backpack setup
```

Pick your cloud from the list. Backpack finds the ones already on your computer, tells you where to get a key if you need one, and checks that everything works.

On your other computer, do the same and pick the same cloud. It joins the same folder.

### Or let your agent do it

Paste this into Claude Code or Codex:

> Set up Backpack for me from https://github.com/K4yv0n/backpack. Read the README first. Ask me which cloud I want. If it's Google Drive, Dropbox, iCloud, OneDrive or Box, run `backpack connect` with that name, then `backpack check`. If it needs a key, don't ask me for it in chat. Tell me to run `backpack setup` in my own terminal. Then run `backpack link`, show me the line it prints, and add it to my CLAUDE.md and AGENTS.md after I say yes.

## Which cloud to pick

| Cloud | What you need | Good for |
|---|---|---|
| Google Drive, Dropbox, iCloud, OneDrive, Box | The desktop app, signed in | Easiest. No keys |
| Cloudflare R2 | A bucket and a key. Billing has to be on, even for the free 10 GB | Fastest for several computers |
| Amazon S3, Backblaze B2, Tigris | A bucket and a key | You already use one of these |
| Any other synced folder or S3 storage | A folder path, or an https address and a key | Everything else |

To skip the questions, use `backpack connect`. Names are `gdrive`, `dropbox`, `icloud`, `onedrive`, `box`, `r2`, `s3`, `b2`, `tigris` and `folder`. For example:

```
backpack connect gdrive
backpack connect r2 --account YOUR-ACCOUNT-ID --bucket my-bucket
```

## Use it

```
backpack link        # share your skills with Claude Code and Codex
backpack watch       # keep syncing while this runs
backpack sync        # sync once
```

Your folder is `~/backpack`, with `memory`, `skills` and `handoffs` inside. `backpack link` also prints the one line to add to your CLAUDE.md and AGENTS.md so agents know to look there.

To start a job in one agent and finish it in another, tell the first one to leave a handoff and the second one to pick it up. They can do it with `backpack handoff "Title"` and `backpack pickup`, or over MCP:

```
claude mcp add backpack -- backpack mcp
codex mcp add backpack -- backpack mcp
```

## Privacy

- There's no Backpack server, no account and no tracking. It only talks to the cloud you pick.
- It only syncs your shared folder. It doesn't look through the rest of your computer.
- Your files and keys never go to me or anyone else who uses Backpack. Everyone connects their own cloud.

## What happens when things go wrong

- **Two agents edit the same file:** both versions are kept. The second one is saved next to it with `.conflict-` in the name.
- **An agent deletes something:** it goes to a trash folder. More than 20 deletes at once wait until you confirm.
- **Your cloud is signed out or unplugged:** Backpack stops. It never treats a missing cloud as an empty one.
- **A file looks like it has a key in it:** it stays on your computer. This catches common key formats, so still don't put secrets in the folder.

## Good to know

- This is version 0.1. Keep a backup of anything you can't lose.
- Every agent follows what's in this folder, so only share the bucket with people you trust.
- Files over 100 MB are skipped. It's made for context, not video.
- Bucket keys are saved as plain text in `~/.backpack/config.json`, readable only by your user account. To keep them out of that file, set `BACKPACK_KEY` and `BACKPACK_SECRET`.
- With desktop-app clouds, speed depends on that app, and two saves in the same second can still clash.
- `backpack watch` checks the cloud every 15 seconds. Change it with `--every 5`.

## What's been tested

| Cloud | Status |
|---|---|
| Google Drive | Works on a real account. Mac, December 2026 |
| Dropbox, iCloud, OneDrive, Box | Ready to use. Same code as Google Drive, not tried on a real account yet |
| R2, S3, B2, Tigris | Ready to use. Automated tests pass against a local stand-in, not tried on a real account yet |
| Linux | Not tried yet |

`backpack check` tests your own cloud any time. If yours works or breaks, open an issue and say which one.

Run the tests with `python3 -m unittest discover -s tests`.
