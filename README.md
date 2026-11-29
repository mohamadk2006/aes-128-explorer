# AES-128 Explorer

EECE 455 – Project 7 ("AES Again"): an interactive, browser-based platform for learning AES-128.
Built with React + TypeScript + Vite. All cryptography runs in the browser; there is no backend.

## Requirements (from the project list)

1. **Rounds** – given a 128-bit key and one data block, show one AES round step by step, pausing after
   each operation; then run a full encryption or decryption showing the key and data after each round.
2. **Avalanche** – store the data after each round, then encrypt again with a new data block (same key)
   or a new key (same block) and show the number of mismatched bits after each round.
3. **Key expansion** – from a 128-bit key, generate the 44 words for the 10 rounds and display each group
   of 4 words together.

## Run it

```bash
npm install
npm run dev     # local development server
npm test        # unit tests (Vitest)
npm run lint    # oxlint
npm run build   # static site in dist/
```

## Code layout

| Path | What | Owner |
| --- | --- | --- |
| `src/aes/types.ts` | Shared types (`Word`, `Block`, `Mode`) | Team – change only after agreeing |
| `src/aes/hex.ts` | Hex parsing and formatting | Team |
| `src/aes/keyExpansion.ts` | S-box, Rcon, RotWord, SubWord, `expandKey` | Part 3 |
| `src/aes/cipher.ts` | Round operations, `encryptTrace` (state after every step/round), `encrypt` | Encryption |
| `src/aes/decipher.ts` | Inverse round operations, `decryptTrace` (state after every step/round), `decrypt` | Decryption |
| `src/aes/avalanche.ts` | Bit difference, `flipBit`, `compareTraces` / `avalanche` (per-round bit mismatch), `diffFrames` (per-step difference for "Follow the bit"), `encryptTraceWeakened` (Break-it lab) | Part 2 |
| `src/aes/modes.ts` | ECB / CBC over several blocks (`runBlocks`, `repeats`) | Rounds (text blocks) |
| `src/parts/rounds/` | Part 1 page | Part 1 |
| `src/parts/avalanche/AvalanchePage.tsx` | Part 2 page (cards 1–5) | Part 2 |
| `src/parts/avalanche/FollowTheBit.tsx` | Card 3: step-by-step replay of how one flipped bit spreads | Part 2 |
| `src/parts/avalanche/BreakItLab.tsx` | Card 5: switch off a part of AES and watch the avalanche fail | Part 2 |
| `src/parts/key-expansion/` | Part 3 page | Part 3 |
| `src/App.tsx` | Navigation between the parts, light / dark toggle | Team |
| `src/theme.ts` | Light / dark theme: saved choice, system default | Team |

### The key expansion contract

`src/aes/keyExpansion.ts` defines what the other parts can rely on:

- `expandKey(key: Block): KeySchedule` → `words` (w0 … w43), `roundKeys` (K0 … K10 as 16-byte blocks)
  and `steps` (how each word was derived, for the display).
- `SBOX`, `INV_SBOX` – the AES S-box and its inverse (Part 1 uses them for SubBytes / InvSubBytes).
- `RC`, `rotWord`, `subWord`.

### The encryption contract

`src/aes/cipher.ts` is used by Part 1 and Part 2:

- `encryptTrace(plaintext, key)` → `rounds[0 … 10]`, each with `roundKey`, `input`, `steps`
  (the state after SubBytes / ShiftRows / MixColumns / AddRoundKey) and `state` (end of round),
  plus the final `ciphertext`.
- `subBytes`, `shiftRows`, `mixColumns`, `addRoundKey`, `encrypt`.

Part 2 compares `rounds[r].state` of two traces to count the differing bits after each round.

### Decryption visualization

On the Rounds page, choose **Decrypt** to step through the inverse operations or select **Full decryption**
to see all round keys and states. Switching modes uses the current result as the new input. Example buttons
load plaintext for encryption and the corresponding ciphertext for decryption.

`src/aes/decipher.ts` reuses the existing key expansion, inverse S-box, field multiplication, and AddRoundKey:

- `decryptTrace(ciphertext, key)` records execution rounds 0 through 10, using keys K10 through K0.
- Each round includes `keyIndex`, `roundKey`, `input`, `steps`, and its final `state`.
- Round 0 applies AddRoundKey(K10); rounds 1 through 9 apply InvShiftRows, InvSubBytes, AddRoundKey,
  and InvMixColumns; round 10 omits InvMixColumns and ends with AddRoundKey(K0).
- `decrypt(ciphertext, key)` returns only the recovered plaintext.

### The avalanche contract

`src/aes/avalanche.ts` (Part 2) builds on `encryptTrace`; it has no AES code of its own:

- `avalanche(plaintextA, keyA, plaintextB, keyB)` → encrypts both pairs and compares them.
- `compareTraces(first, second)` → `AvalancheResult` with `inputBits` (bits that differ in the inputs)
  and `rounds[0 … 10]`, each with `stateA`, `stateB`, `difference` (A ⊕ B), `bits` (0–128),
  `percent` and `bytes` (indices of the differing bytes, for `StateMatrix`'s `highlight`).
- `bitDifference`, `xorBlocks`, `differingBytes`, `popcount8`.
- `flipBit(block, bit)` – bit 0 is the most significant bit of byte 0, bit 127 the least significant
  bit of byte 15 (the order the bits appear in the hex string).

For the "Follow the bit" player:

- `diffFrames(first, second)` → 41 `DiffFrame`s: the start, then one frame after every step of every round
  (round 0 = AddRoundKey; rounds 1–9 = 4 steps; round 10 = 3 steps, no MixColumns). Each frame has
  `round`, `step` (`'Start'` or the step name), `stateA`, `stateB`, `difference`, `bits`, `bytes`,
  `added` (bytes that differ now but did not before this step) and, for AddRoundKey, `keyBits`
  (bits that differ between the two round keys).

For the Break-it lab (educational only, never used for real encryption):

- `Weakening` – `{ noMixColumns?, noShiftRows?, linearSBox? }`.
- `linearSBox(b)` – the AES S-box without the inverse in GF(2⁸): only the affine map, so it is linear.
- `encryptTraceWeakened(plaintext, key, w)` → an `EncryptionTrace` of the weakened cipher (same shape as
  `encryptTrace`, so `compareTraces` works on it). With an empty `Weakening` it equals `encryptTrace`
  (tested).
- `outputDifference(plaintext, key, dPlain, dKey, w)` → ciphertext(P, K) ⊕ ciphertext(P ⊕ dPlain, K ⊕ dKey).

### The Part 2 page

`src/parts/avalanche/AvalanchePage.tsx` shows five cards:

1. **First encryption** – data block (text or hex) and key; stores the 11 round states.
2. **Second encryption** – change the data (same key) or the key (same block), by typing or by clicking any of
   the 128 bits.
3. **Follow the bit** *(optional, closed by default)* – replays the 41 steps one at a time. The grid shows
   the 16 bytes with their 8 bits; a byte that starts to differ takes the colour of the operation that did
   it (violet SubBytes, blue ShiftRows, green MixColumns, amber AddRoundKey), and a sentence explains
   why. The controls match the Rounds page: green **Play** (amber while playing), **Speed**
   Slow / Normal / Fast (2.2 s / 1.3 s / 0.6 s per step, same as Rounds), Restart, ← Back, Next.
   Arrow keys also step. The round buttons jump to a round; the trail on the right (one row per step)
   can be clicked too.
4. **Bit mismatch after each round** – big numbers, a bar chart (the 64-bit ideal is dashed) and
   a table with both states and their XOR.
5. **Break-it lab** *(optional, closed by default)* – three switches: *Remove MixColumns*, *Remove
   ShiftRows*, *Make the S-box linear*. The chart compares real AES (dashed) with the broken cipher for
   the same input. With the textbook example (one bit flipped):

   | Switch | Bits changed at the end | Why it fails |
   | --- | --- | --- |
   | none (real AES) | ≈ 64 | – |
   | Remove MixColumns | 4 (1 of 16 bytes) | nothing mixes bytes; the flip stays in one byte |
   | Remove ShiftRows | 12 (4 of 16 bytes) | nothing moves bytes between columns; one column only |
   | Linear S-box | ≈ 63, but always the same | the output difference no longer depends on the key or the data |

   The linear case looks fine on the chart, so the card has a *predictability test*: 8 random
   key / data pairs with the same flipped bit. Real AES gives 8 different output differences; the linear
   S-box gives the same one every time – exactly what differential cryptanalysis exploits.

Part 2 uses a true **pink** for differences instead of the shared rose (which looked red). The override is
scoped to `.av` in `AvalanchePage.css` (`#db2777` light, `#f472b6` dark), together with the
"2 Avalanche" tab in the top bar, so the other pages are unchanged.

## Design

The shared design system lives in `src/index.css` (Claymorphism: soft 3D cards, thick borders, rounded corners).
Fonts: Baloo 2 for headings, Nunito Sans for text, JetBrains Mono for hex values.

Every AES operation has one colour on every page, so students learn it once. Use the `data-op` attribute
(e.g. `<span className="op-tag" data-op="SubBytes">`) to get the colour in `--c` / `--s`:

| Operation | Colour | Variable |
| --- | --- | --- |
| SubBytes / InvSubBytes | violet | `--op-sub` |
| ShiftRows / InvShiftRows | blue | `--op-shift` |
| MixColumns / InvMixColumns | green | `--op-mix` |
| AddRoundKey, round keys, key expansion | amber | `--op-key` |
| Differences (avalanche) | rose (pink on the Avalanche page) | `--diff` |

Cards, buttons, inputs, tabs and tables of the three parts are styled in `index.css` (`.rd`, `.av`, `.kx`);
each part's own CSS file only keeps its layout. `StateMatrix` replays a short animation on every byte whose value
changes. All animations are turned off when the system asks for reduced motion.

### Light and dark mode

The sun / moon button in the top bar switches the whole app between light and dark.

- The choice is saved in `localStorage` (key `aes-theme`). Until the user picks one, the app follows the
  system setting.
- `index.html` sets the theme before the first paint (no white flash); `src/theme.ts` keeps it in sync
  and sets `data-theme="light" | "dark"` on `<html>`.
- `index.css` has the light tokens in `:root` and the dark ones in `:root[data-theme='dark']`. Every
  colour token (`--bg`, `--surface`, `--text`, `--muted`, `--op-*`, `--diff`, …) has a dark value, so code
  that only uses the tokens works in both themes for free.

Rules for new CSS, so it stays readable in both themes:

- Never hard-code colours (`#fff`, `#b45309`, …); use the tokens.
- Text **on a filled colour** (a green button, a pink cell): `var(--on-fill)` – white in light mode,
  dark in dark mode – instead of `#fff`.
- Dark text on a soft background: `var(--key-ink)` for amber, `var(--diff-ink)` for differences.
- The sticky header uses `var(--header-bg)`.
- To check: click the toggle and look at your page in both modes.

## Working together

1. Never push directly to `main`. Create a branch for your part: `git switch -c <part-name>`.
2. Commit often, then push: `git push -u origin <part-name>`.
3. Open a pull request into `main` on GitHub; another team member reviews it before merging.
4. Before opening a PR, run `npm test`, `npm run lint` and `npm run build`.
5. Pull `main` into your branch regularly (`git pull origin main`) to pick up the others' work.

Reference material: chapter 5 slides (AES) and FIPS-197 (test vectors in Appendix A–C).
