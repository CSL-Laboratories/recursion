"""Stage approved contents without copying the blob on a short write."""


def write_staged(fs, fd, data):
    view = memoryview(data)
    while view:
        view = view[fs.write(fd, view):]
    fs.fsync(fd)


def stage_files(fs, plan, stage_fd, flags, mode):
    """Finish all POSIX writes before any swap. Keep the file identities for rollback."""
    staged = {}
    for index, change in enumerate(plan.changes):
        if change.action == "delete":
            continue
        entry = "f%d" % index
        fd = fs.open(entry, flags, mode, dir_fd=stage_fd)
        try:
            fs.fchmod(fd, mode)
            write_staged(fs, fd, plan.blobs[change.new_sha256].data)
            info = fs.fstat(fd)
            staged[change.name] = entry, (info.st_dev, info.st_ino)
        finally:
            fs.close(fd)
    return staged
