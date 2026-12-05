# Security

This vault is a prototype. It is not audited. Do not put funds in it that you cannot lose.

Report a vulnerability privately with GitHub: open the Security tab of this repo and click "Report a vulnerability". Do not open a public issue with the details.

Include what you found, how to reproduce it and what it affects. We reply within a few days.

In scope: a withdrawal that passes without a valid one-time signature, a one-time key that works twice, a signature that works for a different amount, token, recipient, vault or chain, a way for a non-owner to withdraw, and any difference between `sdk/wots.mjs` and the Solidity verifier.
