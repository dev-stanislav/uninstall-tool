# Inter 4.1 у uninstall-tool

Статичні TTF взято з каталогу `extras/ttf/` в [офіційному випуску Inter 4.1](https://github.com/rsms/inter/releases/tag/v4.1). Файли не змінювали. Текст `LICENSE.txt` з архіву збережено як [OFL.txt](OFL.txt). Додавайте цей файл до кожного дистрибутива зі шрифтами.

Copyright (c) 2016 The Inter Project Authors (https://github.com/rsms/inter). Ліцензія SIL Open Font License 1.1.

| Файл | Родина GDI (Windows name ID 1) | Вага | SHA-256 |
|---|---|---:|---|
| [Inter-4.1.zip](https://github.com/rsms/inter/releases/download/v4.1/Inter-4.1.zip) | — | — | `9883fdd4a49d4fb66bd8177ba6625ef9a64aa45899767dde3d36aa425756b11e` |
| Inter-Regular.ttf | Inter | 400 | `40d692fce188e4471e2b3cba937be967878f631ad3ebbbdcd587687c7ebe0c82` |
| Inter-Medium.ttf | Inter Medium | 500 | `97ad806f526e41546d46365bb3a393145f75b7b1568913db74549ad8b8dba872` |
| Inter-SemiBold.ttf | Inter SemiBold | 600 | `78a843fade9d4612a5567302fb595b56976eb5fcebf4fea5a5912d638bafcde3` |
| OFL.txt | — | — | `262481e844521b326f5ecd053e59b98c8b2da78c8ee1bdbb6e8174305e54935a` |

## Відтворення

Запустіть код із кореня uninstall-tool у Python 3.12 з fontTools 4.69.1. Він перевіряє архів і перезаписує лише три TTF та файл ліцензії в `assets/fonts/`. Встановлювати шрифти у Windows не потрібно.

```python
from hashlib import sha256
from pathlib import Path
from urllib.request import urlretrieve
from zipfile import ZipFile
from fontTools.ttLib import TTFont

archive = Path("build/font-inter/Inter-4.1.zip")
archive.parent.mkdir(parents=True, exist_ok=True)
if not archive.exists():
    urlretrieve("https://github.com/rsms/inter/releases/download/v4.1/Inter-4.1.zip", archive)
if sha256(archive.read_bytes()).hexdigest() != "9883fdd4a49d4fb66bd8177ba6625ef9a64aa45899767dde3d36aa425756b11e":
    raise ValueError("Inter archive SHA-256 mismatch")

dest = Path("assets/fonts")
dest.mkdir(parents=True, exist_ok=True)
letters = "АБВГҐДЕЄЖЗИІЇЙКЛМНОПРСТУФХЦЧШЩЬЮЯЪЫЭЁABCDEFGHIJKLMNOPQRSTUVWXYZ"
chars = letters + letters.lower() + "0123456789ʼ…’«»−–—"
with ZipFile(archive) as source:
    (dest / "OFL.txt").write_bytes(source.read("LICENSE.txt"))
    for style, weight, family in (("Regular", 400, "Inter"), ("Medium", 500, "Inter Medium"),
                                  ("SemiBold", 600, "Inter SemiBold")):
        path = dest / f"Inter-{style}.ttf"
        path.write_bytes(source.read("extras/ttf/" + path.name))
        with TTFont(path, checkChecksums=2) as font:
            assert font["name"].getName(1, 3, 1, 0x0409).toUnicode() == family
            assert "fvar" not in font and font["OS/2"].usWeightClass == weight
            assert font["OS/2"].fsType == 0
            cmap = font.getBestCmap()
            assert all(ord(char) in cmap for char in chars)
        print(path.name, sha256(path.read_bytes()).hexdigest())
print("OFL.txt", sha256((dest / "OFL.txt").read_bytes()).hexdigest())
```

У кожному файлі версії `4.001` є 2 937 гліфів і 2 852 кодові точки в обраній таблиці Unicode. Тест Windows GDI завантажив три файли в пам’ять процесу через `AddFontMemResourceEx`. Для кожної пари родини та ваги з таблиці `GetFontData` повернув побайтово ідентичний файл. Перевірка `GetGlyphIndicesW` охоплювала, зокрема, `ЇїІіЄєҐґЙйЁёЫыЪъЭэʼ…`.
