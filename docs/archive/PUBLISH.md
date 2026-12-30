# Release cad-vapt (no secrets)

```powershell
cd D:\Leave\EL\VAPT
pip install build twine
python -m build
python scripts/check_sdist.py
# Upload only with a token that is never in git:
# twine upload dist/*
```

Or GitHub → Actions → “Publish cad-vapt to PyPI” → input `publish`, after linking a PyPI trusted publisher to this repo.
