# Recorded run from the v5.1 demo

The [public demo](https://cerveth07.github.io/taster-agentware/) shows this Markdownify run at 2× speed from 2:03 to 2:41. Run `fe9378f5849a4c1d` used six saved actions and Docker network `none`. Trial container `716e0006a451` and replay container `698d5e152ac2` passed the task. The run reached `RUNS@L3` and recorded zero trial and replay model requests. [Original audit](audit.jsonl) · [Result](result.json)

## Verify the original run

Run these commands from the repository root after [installing v5.1](../../../README.md#run-the-no-key-quickstart). Both commands work without Docker or an API key.

```bash
taster --no-docker verify-evidence tests/evidence/demo-video
taster --no-docker verify-audit tests/evidence/demo-video/audit.jsonl \
  --expected-head 6d1dd3d771ef4b1853309d4d61ff93a281de9e0e5b4b73e5d908af1e5c07c775
```

The saved audit head anchors all 53 original records. The published `audit.jsonl` and cassette retain their original bytes. The published `result.json` replaces the host-specific `run_dir` with `.`.

## Reproduce the task

The included `six` wheel is the exact preregistered Python 3 retag. Its license is embedded in the wheel. The other wheels come from PyPI and are checked against `WHEEL_SHA256SUMS`.

The cassette contains the six trial actions accepted in archived Terra Live run `7887ebdd0a324d40`. Use the Markdownify source at `26566891a797fcdbe611f062de5add9b97d5ea4b` and overlay the frozen HTML fixture as `taster-input.html`. [Accepted actions](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/blind/markdownify-terra.jsonl#L9-L37) · [Upstream commit](https://github.com/matthewwithanm/python-markdownify/tree/26566891a797fcdbe611f062de5add9b97d5ea4b) · [Preregistered inputs](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5.1/fixtures/blind_v4/preregistration.json)

Prepare the source and the same wheelhouse used in the preregistered trial. Use the installed Taster environment and a Linux Docker daemon. The recorded source came from a Windows checkout, so restore its CRLF endings before copying in the HTML fixture. Downloading the source and wheels and building the image can require internet access.

```bash
evidence="$PWD/tests/evidence/demo-video"
scratch="$(mktemp -d)"
mkdir "$scratch/source" "$scratch/wheels"
curl -fsSL 'https://codeload.github.com/matthewwithanm/python-markdownify/tar.gz/26566891a797fcdbe611f062de5add9b97d5ea4b' \
  -o "$scratch/markdownify.tar.gz"
tar -xzf "$scratch/markdownify.tar.gz" --strip-components=1 -C "$scratch/source"
python - "$scratch/source" <<'PY'
from pathlib import Path
import sys

for path in Path(sys.argv[1]).rglob("*"):
    if path.is_file():
        data = path.read_bytes()
        path.write_bytes(data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
PY
cp fixtures/blind_v4/markdownify-input.html "$scratch/source/taster-input.html"

python -m pip download --only-binary=:all: --no-deps -d "$scratch/wheels" \
  beautifulsoup4==4.13.4 iniconfig==2.0.0 packaging==24.2 peppercorn==0.6 \
  pluggy==1.5.0 pytest==8.3.5 setuptools==75.8.2 \
  soupsieve==2.7 typing-extensions==4.13.2 wheel==0.45.1
cp "$evidence/wheels/six-1.17.0-py3-none-any.whl" "$scratch/wheels/"
(cd "$scratch/wheels" && sha256sum --check "$evidence/WHEEL_SHA256SUMS")
```

With the verified inputs, run the cassette with Docker network `none`. A fresh run produces new container IDs and a new audit head.

```bash
taster doctor --build --net-mode none
taster run "$scratch/source" --task "$evidence/markdownify-task.yaml" \
  --wheelhouse "$scratch/wheels" --planner recorded \
  --cassette "$evidence/markdownify-recorded.json" --net-mode none \
  --state-dir "$scratch/runs"
```
