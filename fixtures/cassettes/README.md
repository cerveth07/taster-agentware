# Authored planner cassettes

The steps were authored for the bundled fixtures. Each first read has a reference observation digest from a real Docker trial. Taster records a `DRIFT` event if the captured status, stdout, and stderr produce a different hash.

The sandbox still executes every approved step. The control plane evaluates the external task and verifies the accepted recipe in a fresh sandbox.
