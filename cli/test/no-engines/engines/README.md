This directory holds no engine on purpose. The tests and `pnpm fixtures` set `QUALOR_ENGINES_DIR` to
it: an explicit directory ends the search for the engine bundle, so a test never downloads one and
never finds the one a developer has installed.
