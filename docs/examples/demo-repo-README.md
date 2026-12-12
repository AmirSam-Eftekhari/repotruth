# Demo
Requires Python 3.8+.

See [guide](docs/guide.md) and [missing](docs/nope.md#x).

```bash
pip install -r requirements.txt
pip install -e .[dev,docs]
pytest tests/
python -m pkg
```
Edit `src/pkg/cfg.yaml` and `config/settings.toml`. Run `demo --help`.
