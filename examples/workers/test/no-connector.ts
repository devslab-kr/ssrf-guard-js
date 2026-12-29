// This Worker fixture has no Node HTTP adapter. Fail at import time so the
// guard exercises the same optional dependency fallback as on the edge.
throw new Error('No Node HTTP connector in this Worker fixture');
