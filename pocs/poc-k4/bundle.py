"""POC-K4: deterministic source bundle. Standard library only; run with python3 -I.

  python3 -I bundle.py stage KIT LIST DEST
      Copies the files named in LIST (NUL-separated paths relative to KIT, as `git ls-files -z`
      writes them) from KIT into DEST. Symbolic links and special files are refused. Only the
      content and the owner's execute bit are kept.

  python3 -I bundle.py pack TREE TOP EPOCH OUT
      Writes OUT, a .tar.gz of every file under TREE, each under the prefix TOP/. The bytes depend
      only on the tree's paths, contents and execute bits: entries sorted by path, every mtime set
      to EPOCH (SOURCE_DATE_EPOCH), owner and group 0 with empty names, modes 0644 or 0755 (0755
      for directories), no extended attributes, PAX format, gzip level 9 with no file name and a
      zero timestamp in its header.
"""

import gzip
import os
import shutil
import stat
import sys
import tarfile


def fail(msg):
    sys.stderr.write("bundle.py: " + msg + "\n")
    sys.exit(1)


def stage(kit, listing, dest):
    with open(listing, "rb") as f:
        names = [n.decode("utf-8") for n in f.read().split(b"\0") if n]
    if not names:
        fail("empty file list")
    for rel in sorted(set(names)):
        if rel.startswith("/") or ".." in rel.split("/"):
            fail("unsafe path in list: " + rel)
        src = os.path.join(kit, rel)
        st = os.lstat(src)
        if not stat.S_ISREG(st.st_mode):
            fail("not a regular file: " + rel)
        dst = os.path.join(dest, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copyfile(src, dst)
        os.chmod(dst, 0o755 if st.st_mode & stat.S_IXUSR else 0o644)
    print("staged %d files" % len(set(names)))


def entries(tree):
    out = []
    for root, dirs, files in os.walk(tree):
        for name in dirs + files:
            full = os.path.join(root, name)
            rel = os.path.relpath(full, tree).replace(os.sep, "/")
            out.append((rel, full))
    out.sort(key=lambda e: e[0].encode("utf-8"))
    return out


def pack(tree, top, epoch, out):
    if "/" in top or not top:
        fail("bad top directory name")
    tmp = out + ".tmp"
    count = 0
    with open(tmp, "wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", compresslevel=9, fileobj=raw, mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tar:

                def info(name, mode):
                    ti = tarfile.TarInfo(name)
                    ti.mtime = epoch
                    ti.uid = ti.gid = 0
                    ti.uname = ti.gname = ""
                    ti.mode = mode
                    return ti

                d = info(top, 0o755)
                d.type = tarfile.DIRTYPE
                tar.addfile(d)
                for rel, full in entries(tree):
                    st = os.lstat(full)
                    name = top + "/" + rel
                    if stat.S_ISDIR(st.st_mode):
                        ti = info(name, 0o755)
                        ti.type = tarfile.DIRTYPE
                        tar.addfile(ti)
                    elif stat.S_ISREG(st.st_mode):
                        ti = info(name, 0o755 if st.st_mode & stat.S_IXUSR else 0o644)
                        ti.size = st.st_size
                        with open(full, "rb") as f:
                            tar.addfile(ti, f)
                        count += 1
                    else:
                        fail("not a regular file or directory: " + rel)
    os.replace(tmp, out)
    print("packed %d files into %s" % (count, out))


def main(argv):
    if len(argv) == 5 and argv[1] == "stage":
        stage(argv[2], argv[3], argv[4])
    elif len(argv) == 6 and argv[1] == "pack":
        pack(argv[2], argv[3], int(argv[4]), argv[5])
    else:
        fail("usage: bundle.py stage KIT LIST DEST | pack TREE TOP EPOCH OUT")


if __name__ == "__main__":
    main(sys.argv)
