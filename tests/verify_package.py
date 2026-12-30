"""Read the embedded MSI cabinet without starting Windows Installer."""
import ctypes as ct
import hashlib
from pathlib import Path
import subprocess
import struct
import tempfile
from xml.etree import ElementTree
from zipfile import ZipFile

root = Path(__file__).resolve().parents[1]
dist = root / "dist"
api = ct.WinDLL("msi")
D = ct.c_uint32
P = ct.byref


def check(code):
    if code:
        raise OSError(code, "MSI database read failed")


def msi_value(db, table, key, column):
    view, record = D(), D()
    try:
        query = f"SELECT ~{column}~ FROM ~{table}~ WHERE ~{table}~ = '{key}'".replace("~", chr(96))
        check(api.MsiDatabaseOpenViewW(db, query, P(view)))
        check(api.MsiViewExecute(view, 0))
        check(api.MsiViewFetch(view, P(record)))
        name = ct.create_unicode_buffer(512)
        size = D(len(name))
        check(api.MsiRecordGetStringW(record, 1, name, P(size)))
        # MSI can store both the short DOS name and the long name.
        return name.value.split("|")[-1]
    finally:
        for handle in record, view:
            if handle.value:
                api.MsiCloseHandle(handle)


def check_installer(db):
    # Check the built MSI tables, including the path and Start menu target.
    fields = [
        ("Property", "ProductName", "Value", "uninstall-tool"),
        ("Property", "ProductVersion", "Value", "1.3.0"),
        ("Property", "ProductCode", "Value", "{4EC99D69-9047-4111-844E-1DB583B2746E}"),
        ("Property", "UpgradeCode", "Value", "{C79B141B-D87B-454F-8916-91B1C56A9123}"),
        ("Directory", "UserPrograms", "Directory_Parent", "LocalAppDataFolder"),
        ("Directory", "UserPrograms", "DefaultDir", "Programs"),
        ("Directory", "INSTALLFOLDER", "Directory_Parent", "UserPrograms"),
        ("Directory", "INSTALLFOLDER", "DefaultDir", "uninstall-tool"),
        ("Shortcut", "StartUninstallTool", "Name", "uninstall-tool"),
        ("Shortcut", "StartUninstallTool", "Target", "[INSTALLFOLDER]uninstall-tool.exe"),
        ("File", "UninstallToolExe", "FileName", "uninstall-tool.exe"),
        ("File", "UninstallToolCli", "FileName", "uninstall-tool-cli.exe"),
        ("File", "UninstallToolIcon", "FileName", "uninstall-tool.ico"),
        ("File", "InterOFL", "FileName", "Inter-OFL.txt"),
    ]
    for table, key, column, expected in fields:
        value = msi_value(db, table, key, column)
        if value != expected:
            raise ValueError(f"Unexpected MSI {table}.{key}.{column}: {value!r}")


def cabinet(msi, output):
    db, view, record = D(), D(), D()
    try:
        check(api.MsiOpenDatabaseW(str(msi), None, P(db)))
        if msi.name == "uninstall-tool-Service-x64.msi":
            for table, key, column, expected in [
                ("Property","ProductVersion","Value","1.3.0"),
                ("Property","ProductCode","Value","{FE963117-05C5-487E-ACEB-CC0BF9AEC124}"),
                ("Property","UpgradeCode","Value","{F24E4789-B48C-484E-88D6-E6C6CE624AEF}"),
                ("Directory","ServiceDir","Directory_Parent","ProgramFiles64Folder"),
                ("File","ServiceExe","FileName","uninstall-tool-service.exe"),
                ("ServiceInstall","MonitorInstaller","Name","UninstallToolMonitor"),
                ("ServiceInstall","MonitorInstaller","StartName",r"NT AUTHORITY\LocalService"),
                ("ServiceInstall","MonitorInstaller","StartType","2"),
                ("ServiceControl","MonitorControl","Name","UninstallToolMonitor"),
                ("ServiceControl","MonitorControl","Event","163"),
            ]:
                value = msi_value(db,table,key,column)
                if value != expected:
                    raise ValueError(f"Unexpected {table}.{key}.{column} {value!r}, expected {expected}")
        else:
            check_installer(db)
        query = "SELECT ~Name~, ~Data~ FROM ~_Streams~".replace("~", chr(96))
        check(api.MsiDatabaseOpenViewW(db, query, P(view)))
        check(api.MsiViewExecute(view, 0))
        while True:
            check(api.MsiViewFetch(view, P(record)))
            name = ct.create_unicode_buffer(4096)
            size = D(len(name))
            check(api.MsiRecordGetStringW(record, 1, name, P(size)))
            if name.value.lower().endswith(".cab"):
                break
            api.MsiCloseHandle(record)
            record = D()
        with output.open("wb") as stream:
            buf = ct.create_string_buffer(65536)
            while True:
                n = D(len(buf))
                check(api.MsiRecordReadStream(record, 2, buf, P(n)))
                if not n.value:
                    break
                stream.write(buf.raw[:n.value])
    finally:
        for handle in record, view, db:
            if handle.value:
                api.MsiCloseHandle(handle)


def main():
    license_file = root / "assets" / "fonts" / "OFL.txt"
    if not license_file.read_bytes().strip():
        raise ValueError("Missing Inter license text")
    sources = {"UninstallToolExe": dist / "uninstall-tool.exe", "UninstallToolCli": dist / "uninstall-tool-cli.exe",
               "UninstallToolIcon": root / "uninstall-tool.ico", "InterOFL": license_file}
    with tempfile.TemporaryDirectory(dir=root / "build") as work:
        folder = Path(work)
        cab = folder / "payload.cab"
        cabinet(dist / "uninstall-tool-Setup-x64.msi", cab)
        subprocess.run(["expand.exe", str(cab), "-F:*", work], check=True, capture_output=True)
        for name, src in sources.items():
            if (folder / name).read_bytes() != src.read_bytes():
                raise ValueError("Mismatched MSI payload " + name)
            print(name, hashlib.sha256(src.read_bytes()).hexdigest())
    with ZipFile(dist / "uninstall-tool-Portable-x64.zip") as z:
        expected = {"uninstall-tool.exe": dist / "uninstall-tool.exe", "uninstall-tool-cli.exe": dist / "uninstall-tool-cli.exe",
                    "portable.ini": dist / "portable.ini", "README.md": root / "README.md",
                    "Inter-OFL.txt": license_file}
        if sorted(z.namelist()) != sorted(expected):
            raise ValueError(z.namelist())
        if z.read("portable.ini").splitlines() != [b"[uninstall-tool]"]:
            raise ValueError("Unexpected portable marker")
        for name, path in expected.items():
            if z.read(name) != path.read_bytes():
                raise ValueError(name)
    print("PASS: installer cabinet and portable archive match tested binaries and Inter license")
    with tempfile.TemporaryDirectory(dir=root / "build") as work:
        folder = Path(work)
        cab = folder / "service.cab"
        cabinet(dist / "uninstall-tool-Service-x64.msi", cab)
        subprocess.run(["expand.exe", str(cab), "-F:ServiceExe", str(folder / "ServiceExe")], check=True, capture_output=True)
        if (folder / "ServiceExe").read_bytes() != (dist / "uninstall-tool-service.exe").read_bytes():
            raise ValueError("Service MSI binary mismatch")
    print("PASS: separate LocalService package, SCM lifecycle, installation directory and payload")
    if list(dist.glob("*.sys")) or list(dist.glob("*-Driver-*.zip")):
        raise ValueError("Unexpected kernel package in dist")
    for filename, subsystem in (("uninstall-tool.exe", 2), ("uninstall-tool-cli.exe", 3), ("uninstall-tool-service.exe", 3)):
        data = (dist / filename).read_bytes()
        offset = struct.unpack_from("<I", data, 60)[0]
        signature, machine = struct.unpack_from("<4sH", data, offset)
        opt = offset + 24
        if signature != b"PE\0\0" or machine != 0x8664 or struct.unpack_from("<H", data, opt)[0] != 0x20b:
            raise ValueError(f"Invalid x64 image: {filename}")
        if struct.unpack_from("<H", data, opt + 68)[0] != subsystem:
            raise ValueError(f"Unexpected subsystem: {filename}")
    src = {p.name: p for p in root.iterdir() if p.is_file() and
           (p.suffix in (".cpp", ".hpp", ".cmd", ".ps1", ".wxs", ".ico", ".rc", ".mc") or
            p.name in {".gitignore", "README.md", "DESIGN.md"})}
    tests = {p.relative_to(root).as_posix(): p for p in (root / "tests").rglob("*") if p.is_file()}
    assets = {p.relative_to(root).as_posix(): p for p in (root / "assets").rglob("*") if p.is_file()}
    icons = {p.name: p for p in (root / "assets" / "icons").glob("*.svg")}
    fonts = list((root / "assets" / "fonts").glob("*.ttf"))
    faces = {"Inter-Regular.ttf", "Inter-Medium.ttf", "Inter-SemiBold.ttf"}
    if len(icons) != 24 or "type.svg" in icons or {p.name for p in fonts} != faces:
        raise ValueError("Incomplete dark theme artwork or typography")
    for svg in icons.values():
        doc = ElementTree.parse(svg).getroot()
        if doc.tag != "{http://www.w3.org/2000/svg}svg" or doc.get("viewBox") != "0 0 24 24":
            raise ValueError(f"Invalid icon: {svg.name}")
    gui, cli = (dist / "uninstall-tool.exe").read_bytes(), (dist / "uninstall-tool-cli.exe").read_bytes()
    for path in [*icons.values(), *fonts, license_file]:
        payload = path.read_bytes()
        if payload not in gui or payload in cli:
            raise ValueError(f"Incorrect GUI/CLI resource: {path.name}")
    print("PASS: 24 SVG files, three Inter faces and OFL embedded only in desktop executable")
    for archive, expected in (("uninstall-tool-Source.zip", {**src, **tests, **assets}),
                              ("uninstall-tool-Icons.zip", icons)):
        with ZipFile(dist / archive) as package:
            files = {p.replace(chr(92), "/"): p for p in package.namelist() if not p.endswith("/")}
            if set(files) != set(expected):
                raise ValueError(f"{archive}: {set(files) ^ set(expected)}")
            for name, path in expected.items():
                if package.read(files[name]) != path.read_bytes():
                    raise ValueError(f"{archive} mismatch: {name}")
        print(f"PASS: {archive} matches {len(expected)} files")


if __name__ == "__main__":
    main()
