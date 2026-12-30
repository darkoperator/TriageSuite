# Releasing the walkthrough

These steps are done by hand, by the owner of the repository. **Do steps 1 to 4 before building the archives and
installers:** they contain `README.md` and `docs/WALKTHROUGH.md`, so the addresses must be right by then.

## 1. Decide about the capture

**Publish `WEB01-collection.zip` only if its publication is approved.** It has not been approved so far. Read
[lab/CAPTURE.md](lab/CAPTURE.md), the list of what is in it, before deciding. What it holds that is sensitive:

- the SAM and SECURITY hives, with the **password hashes** of the lab machine's accounts;
- the lab machine's **private SSH host keys**, in `C:/ProgramData/ssh`.

Both belong to one disposable machine and open nothing else. Published files can be copied, so this cannot be undone.

Check that you have the right file. An earlier capture was rejected and must never be published:

```bash
sha256sum target/walkthrough/capture/WEB01-collection.zip
# 877bfb5766b3119569e9b81708b8b79ed98fa31985b7947f58f788b35300cf6a
```

## 2. The capture's section in the guide

The guide says that the capture is not published, and has no link to it. **If it is not published, change nothing.**

**If it is published,** replace everything in `docs/WALKTHROUGH.md` from the heading *The demo capture* up to the heading
*1. Install* with this, and put the address the file will have in place of `CAPTURE_URL`:
`https://github.com/darkoperator/TriageSuite/releases/download/<tag>/WEB01-collection.zip`.

````markdown
### The demo capture

[WEB01-collection.zip](CAPTURE_URL) is the capture used here. It comes from a lab machine built for this guide.

| | |
|---|---|
| File | `WEB01-collection.zip` |
| Size | 525,255,089 bytes |
| SHA-256 | `877bfb5766b3119569e9b81708b8b79ed98fa31985b7947f58f788b35300cf6a` |

Save it in your case folder and check it there:

```powershell
Get-FileHash .\WEB01-collection.zip
```

You can also follow the guide with a capture of your own. The steps are the same; the addresses, names and numbers are
those of the demo.
````

## 3. The film

1. Watch `target/walkthrough/walkthrough.mp4` once from start to end. [film/README.md](film/README.md) says how to render
   it.
2. On GitHub, open `README.md` in the web editor and drop the MP4 into the text. GitHub uploads it and writes its address,
   `https://github.com/user-attachments/assets/…`. Copy the address and leave the editor without committing.
3. In `README.md`, make that address the link of the loop, in place of `docs/WALKTHROUGH.md`, and delete the comment above it.
   Leave the text link to the guide below it.

The MP4 is about 18 MB. If GitHub refuses it for its size, attach it to the release only (step 5) and use its address there.

## 4. Check

Nothing may be left to fill in. This must print nothing:

```bash
git grep -nE 'CAPTURE_URL|FILM_URL' -- README.md docs
```

The guide's commands must still work, on a case that `case/build-case.sh` built:

```bash
bash walkthrough/check-guide.sh C:/Walkthrough/work
```

Commit, and build the archives and installers.

## 5. The release

Attach to the release, beside the archives and installers:

- `target/walkthrough/walkthrough.mp4`;
- `target/walkthrough/capture/WEB01-collection.zip`, **only if step 1 approved it**.

Then open the README and the guide on GitHub, signed out, and click the loop. If the capture is published, download it too, and
compare its SHA-256 with the one in the guide.
