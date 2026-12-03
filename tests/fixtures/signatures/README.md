Detached signatures over a one-line dummy file, made with throwaway keys that were
deleted afterwards: `gpg --detach-sign` (Ed25519, binary), `gpg --armor --detach-sign`
(RSA 2048) and `ssh-keygen -Y sign -n file` (Ed25519, ECDSA P-256, RSA). They contain
no private key material. Other formats are generated inside the tests.
