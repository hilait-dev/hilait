# Hilait design language

How Hilait looks and speaks, everywhere: the app, the website, the documentation, the videos and the pictures. The app is the reference. The values here are the ones in [`theme.css`](../src/hilait/static/theme.css); a test fails if they differ, so change both together.

## What it has to feel like

Simple to use, easy to manage, modern, solid and secure. Clean and obvious: someone who opens a screen for the first time knows what it is and what to do.

## Logo

A ring that is almost closed, with a prompt sign inside, and one dot in the opening.

| Part | Color | Meaning |
| --- | --- | --- |
| Tile | Teal `#142b30` | Hilait |
| Ring and prompt sign | Mint `#99d6c0` | The agent and the machine, kept inside |
| Dot | Apricot `#e8b78b` | The person, who decides what goes through |

- Files: `logo.png` and the `icon-*.png` files in `src/hilait/static/`. The drawing as vectors is `img/mark.svg` in the website repository.
- The logo is always the whole tile with its own colors, in light and dark mode. Do not recolor it, redraw it, stretch it, tilt it, or add shadow or glow.
- Leave free space around it of at least a quarter of its width. Do not show it smaller than 16 pixels.
- Next to it, the name is written "Hilait", with a capital H and in the normal text color. In running text there is no logo.

## Colors

Color has a meaning. It is never decoration.

- **Mint and green:** the agent, the machine, connected, going well.
- **Apricot:** a person decides. Used on the website, in videos and in the logo.
- **Red:** an error, or an action that destroys something or cuts someone off.
- **Yellow:** caution.
- Everything else is quiet. If a screen has several strong colors, something is wrong.

Never use a color as the only sign. Add a word or an icon.

### The app, in dark and light mode

| Name | Dark | Light | Used for |
| --- | --- | --- | --- |
| `--bg` | `#0e1718` | `#f2f6f3` | The page behind everything |
| `--panel` | `#142022` | `#ffffff` | Side panels and dialogs |
| `--pane` | `#101b1d` | `#f8faf8` | Quiet areas inside a panel |
| `--surface` | `#192729` | `#ffffff` | Cards and rows |
| `--surface-soft` | `#1e3030` | `#eaf2ed` | A card inside a card, hover |
| `--field` | `#101b1d` | `#ffffff` | Inside of input boxes |
| `--line` | `#344b49` | `#c8d7ce` | Dividers and quiet borders |
| `--line-strong` | `#5f7c76` | `#7a9387` | Borders of things that people use, such as input boxes |
| `--text` | `#edf5f1` | `#172923` | Main text |
| `--muted` | `#b4c7c0` | `#435e53` | Second-level text |
| `--subtle` | `#91aca2` | `#526d60` | Small labels and times |
| `--accent` | `#94ddbf` | `#1c674b` | Active, connected, links, chosen |
| `--accent-soft` | `#203e35` | `#e0f0e6` | Background for good news |
| `--primary` | `#2b7056` | `#216747` | The main button |
| `--primary-hover` | `#348567` | `#175439` | The main button under the pointer |
| `--on-primary` | `#ffffff` | `#ffffff` | Text on the main button |
| `--button` | `#233638` | `#e9f0ea` | Every other button |
| `--button-hover` | `#304746` | `#dbe8de` | Every other button under the pointer |
| `--selected` | `#29433b` | `#dcefe3` | The chosen row or tab |
| `--danger` | `#ffb5ae` | `#a52e37` | Errors, and actions that destroy or cut off |
| `--danger-soft` | `#452c2e` | `#fae5e5` | Background for those |
| `--warning` | `#e7c77e` | `#84560d` | Caution, needs attention |
| `--warning-soft` | `#4b3d23` | `#f8edce` | Background for that |
| `--focus` | `#b5f5d7` | `#135d9a` | The ring around what the keyboard is on |
| `--terminal-bg` | `#000000` | `#000000` | Terminal, always black |
| `--terminal-fg` | `#e2eee8` | `#e8f0ec` | Terminal text |

- Write the name in the code, never the value. A new color needs a name, both modes and a line here.
- Both modes are equal. A screen is finished when it is right in both. Hilait follows the setting of the device. There is no switch.
- `--subtle` is too weak on `--selected` in dark mode (4.4 to 1). Use `--muted` there.
- `--line-strong` reaches 3 to 1 on `--bg`, `--panel` and `--surface`, and not on `--button` or `--selected`.

### Brand colors for videos, pictures and the website

Teal `#142b30`, mint `#99d6c0`, apricot `#e8b78b`, light text `#edf4ef`. They are dark only.

## Letters

| Font | Where |
| --- | --- |
| Inter (`--font-sans`) | The app, and labels in videos |
| JetBrains Mono (`--font-mono`) | Terminals, commands, codes, fingerprints, file names |
| Funnel Display and Funnel Sans | Headlines and text of the website and the documentation |

All fonts are files of our own. Nothing is loaded from another site.

Sizes in the app: 11, 12, 13, 14 (normal text), 15, 18, 22 and 26 pixels (`--text-2xs` to `--text-2xl`). Nothing that someone needs for a decision is smaller than 13. Weights: 400 for text, 500 for buttons, 600 to 650 for headings and the main button.

## Space, corners and sizes

- Space: 4, 8, 12, 16, 20 or 24 pixels (`--space-1` to `--space-6`). When in doubt, more space and fewer lines.
- Corners: 6, 8, 12 or 16 pixels (`--radius-sm` to `--radius-xl`). The bigger the element, the bigger the corner.
- Height of buttons and boxes: 40 pixels, small ones 32. On touch screens 44 and 40.
- Layout: the navigation on the left and one page beside it. Up to 700 pixels, the navigation is at the bottom. A page is at most 760 pixels wide, a form 560. On a phone, dialogs come from the bottom.
- The navigation has four places: Machines, Agents, Log, Settings. Everything else is a page inside one of them, with the way back at its top, such as "‹ Settings". Do not add a fifth.

## Buttons

| Kind | Look | Rule |
| --- | --- | --- |
| Main (`.primary`) | Filled green | At most one on a screen: what most people want to do now |
| Normal | Quiet background | Everything else |
| Danger (`.danger`) | Red text and red border | Destroys something, or cuts off an agent |

A button says what it does, with a verb: "Approve agent", not "OK".

## Icons and movement

- Simple line icons, 19 pixels, line 1.8, round ends, in the color of the text. No emoji, and no mixed icon styles.
- An icon alone is only for something that everybody knows, such as close. It still has a name for screen readers.
- Movement only shows that something changed or is still working. It stops for people who turned movement off on their device.

## Words

- Everyday words and short sentences. No jargon, no marketing, no jokes, no exclamation marks.
- One thing has one name, in the app, the documentation and the videos. Look for the existing name first.

  | Word | Means | Not |
  | --- | --- | --- |
  | Machine | A computer that Hilait knows | Connection, host, server |
  | Account | A login on a machine, called by its username | Profile, tier, privilege |
  | Agent | The AI that asks | Client, bot |
  | Request | What waits for the owner | Grant, prompt |
  | Approve, Deny | The two answers | Allow, accept, reject |
  | Pause, Continue, Stop | What the owner can do with an agent that works | Revoke, disconnect, take over |
  | Secret | A token, password or key that an agent may use | Credential |
  | Log | What agents did | Activity, audit log |

- Labels start with a capital letter and go on in lower case: "Create backup".
- An error says what happened and what to do next. It never blames, and never shows only a code.
- A technical word that cannot be avoided, such as "fingerprint", is explained in the same place in one short sentence.

## Known differences

These exist today. Do not copy them to new places.

- The app uses a slightly stronger mint (`#94ddbf`) than the logo and the website (`#99d6c0`).
- The app does not use apricot, although it stands for the person who decides.
- The website and the documentation use other fonts than the app, and have no light mode.
