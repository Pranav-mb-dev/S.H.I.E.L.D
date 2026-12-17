# Walkthrough page redesign: design and plan

**Why.** The page explains S.H.I.E.L.D., but the flow is lost: nine equal boxes in a row, no
connections, and blocked attacks look like any other step. The redesign makes the flow map the
centrepiece. It leans towards a live demo.

**Approved design**
1. A map with zones (AI agents, trusted code, bank, human, audit log) joined by lines. The
   gateway is a wall in front of the bank, because every bank read and write goes through it.
2. A pulse travels each line. Used paths stay softly lit. The wall shows the 14 checks.
3. Key moments stand out: blocked call, human approval, freeze.
4. The 12 stages become a slim timeline grouped Plan, Investigate, Decide, Act.
5. One large caption, details below it, full audit log collapsed until opened.
6. Scenario cards replace the dropdown, with attacks marked.

**Must keep.** Every detail view in `views.js` (work orders, tool calls, 14 checks, evidence
packs, executor checks, approval screen) is unchanged. So are playback controls and keys, live
mode options, colour meanings, phone layout and reduced motion.

**Non-goals.** No change to how runs execute, to the API, or to the steps in `flow.js`. No
outside libraries, fonts or inline scripts (the page's content-security policy forbids them).

**Approaches considered**
- *Dedicated SVG map module (chosen):* real routes and exact motion, testable without a browser.
- *Lines measured between HTML boxes:* less code, but fragile when the page resizes.
- *CSS restyle only:* cheapest, but cannot show paths or the wall.

## Plan
- [x] `tests/js/flow.test.cjs`, `tests/test_web.py`: failing tests. Every step of every real
  scenario has a route in both map layouts; denied calls stop at the wall with the real check
  number; the bank shows FROZEN only from the read-back step; attacks are marked.
- [x] `shield/web/static/map.js`: `routeOf(beat, D)`, `toneOf(beat, D, ctx)`,
  `frozenAt(beats, cur, D)`, `LAYOUTS`, `PHASES`, and `create(svg)` for drawing.
- [x] `shield/web/server.py`: serve `/map.js`.
- [x] `index.html`, `app.css`, `app.js`: launch cards, map stage, caption, player dock, log.
- [x] README paragraph; run all tests; check in a real browser at desktop and phone sizes,
  with an approved run, a blocked attack and reduced motion.
