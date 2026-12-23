Rules for all work in this repo:
- One branch per task. Don't push, publish or merge without asking me.
- Never edit, delete or skip existing tests or corpus labels to make them pass. If one looks wrong, stop and tell me.
- No new runtime dependencies.
- Default-deny and deny-beats-permit must not weaken. If a change makes anything more permissive, say so and add adversarial tests.
- Before saying done: npm run typecheck, npm test, npm run corpus, npm run diff, npm run demo. Paste the real output.
