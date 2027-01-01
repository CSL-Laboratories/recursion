"""Source checks, pin and grant policy, and admission against the revocation store."""

from __future__ import annotations

from pathlib import Path


def _fetch_named(git_repository: str | None, chosen) -> bytes:
    """Fetch the named commit. Refuse before creating a profile file."""
    if git_repository is None or chosen.source_commit is None or chosen.source_path is None:
        raise install.InstallRefused("source_unavailable")
    manifest = install._parsed_manifest(chosen.manifest)
    if chosen.artifact_sha256 != manifest.artifact_sha256:
        raise install.InstallRefused("release_artifact_digest_mismatch")
    if chosen.manifest_sha256 != install.hashlib.sha256(chosen.manifest).hexdigest():
        raise install.InstallRefused("release_manifest_digest_mismatch")
    repository = git_repository if type(git_repository) is str else install.os.fspath(git_repository)
    try:
        return install.fetch_plugin_source(
            repository, chosen.source_commit, chosen.source_path,
            expected_sha256=manifest.artifact_sha256, install_scripts=manifest.install_scripts)
    except install.SourceRefused as exc:
        raise install.InstallRefused(exc.code) from None


def _parsed_manifest(raw: bytes):
    try:
        return install.parse_manifest(raw)
    except install.Refused as exc:
        raise install.InstallRefused(exc.code, detail=exc.detail) from None


def _decode_signature_raw(raw: bytes | None) -> str | None:
    try:
        return install.decode_signature_bytes(raw)
    except install.Refused as exc:
        raise install.InstallRefused(exc.code, detail=exc.detail) from None


def _next_pin(snapshot: Snapshot, manifest, trust_name: str, signer, reason: str, signature_text, confirm,
              config=None, grants=None):
    """The pin this release leaves, or None. A pinned plugin's release that is not signed by a trusted key
    refuses; one signed by another trusted key moves the pin only after the user's typed yes."""
    held = snapshot.pins.get(manifest.plugin_id)
    if held is None:
        return {"signer_key_id": signer, "version": manifest.version} if trust_name == "signed" else None
    if trust_name != "signed":
        raise install._update_refused(manifest, held["signer_key_id"], reason, signature_text, config,
                                      install._trusted_ids(snapshot))
    if signer != held["signer_key_id"]:
        question = (f"The plugin {manifest.plugin_id} is pinned to the key {held['signer_key_id']}; this release "
                    f"is signed by {signer}, which is on this install's trusted list, and "
                    f"{install._grant_after(snapshot, grants, manifest.plugin_id, signer)}. "
                    f"Type yes to move the pin to {signer}:")
        if not install._confirmed(confirm, question):
            raise install.NothingChanged(
                f"the plugin {manifest.plugin_id} stays pinned to the key "
                f"{held['signer_key_id']}: the answer was not yes, and nothing was written.")
    return {"signer_key_id": signer, "version": manifest.version}


def _grant_after(snapshot: Snapshot, grants, plugin_id: str, signer: str) -> str:
    """What the move leaves of the plugin's grant: kept and named, given and named, dropped, or none."""
    before = snapshot.grants.get(plugin_id)
    after = None if grants is None else grants.get(plugin_id)
    if after is not None:
        named = ", ".join(after.permissions) or "no permission"
        verb = "is kept" if after == before else "is given"
        return f"its grant of {named}, bound to this release and the key {signer}, {verb}"
    if before is not None:
        return "its grant is dropped"
    return "it holds no grant"


def _update_refused(manifest, key: str, reason: str, signature_text, config=None, trusted=None) -> InstallRefused:
    """``update_unsigned_over_signed``: what failed, and the two ways forward."""
    plugin_id = manifest.plugin_id
    if signature_text is None:
        what = "is unsigned"
    elif reason == "signer_not_on_trusted_list":
        what = f"is signed by the key {install.key_id(manifest.developer_key)}, which is not on this install's trusted list"
    else:
        what = f"does not pass this install's signature check ({reason})"
    if trusted is None or key in trusted:
        forward = f"Install a release signed by {key}"
    else:
        forward = (f"The key {key} is not on this install's trusted list: put it on the trusted list again, or "
                   f"install a release signed by a key that is on it")
    return install.InstallRefused("update_unsigned_over_signed", detail=(
        f"The plugin {plugin_id} is pinned to the key {key}, and its release {manifest.version} {what}. Nothing "
        f"was written: the installed release, its grant and its generation are as they were. "
        f"{forward}, or run: {install._command(config, 'unpin', plugin_id)} (it asks a typed yes, then drops the pin "
        f"and every grant of {plugin_id}, which stays installed as a local unsigned plugin)."), show_detail=True)


def _trusted_ids(snapshot: Snapshot) -> frozenset:
    """The key ids of this install's trusted keys."""
    return frozenset(install.key_id(value) for value in snapshot.trusted_keys.values())


def _pins_from_grants(snapshot: Snapshot) -> dict:
    """For a file written before pins existed: each installed plugin whose grant names a signing key is pinned
    to it, at the installed version. A grant whose plugin is not installed pins nothing."""
    pins = {}
    for plugin_id, grant in snapshot.grants.items():
        plugin = snapshot.plugins.get(plugin_id)
        if grant.signer_key_id is None or plugin is None:
            continue
        _, version = install._profile_identity(plugin.manifest)
        pins[plugin_id] = {"signer_key_id": grant.signer_key_id, "version": version}
    return pins


def _asks_for_more(running, release) -> list:
    """One line for each permission, network destination, credential reference or install script ``release``
    requests that the running release (None: no release is installed) did not."""
    def new(name: str) -> list:
        return [value for value in getattr(release, name) if running is None or value not in getattr(running, name)]

    more = ([f"the permission {perm}" for perm in new("permissions")]
            + [f"the network destination {host}" for host in new("network_destinations")]
            + [f"the credential reference {ref}" for ref in new("credential_refs")]
            + [f"the install script {script}" for script in new("install_scripts")])
    tail = ("and no release of it is installed" if running is None
            else f"which the running release {running.version} did not request")
    return [f"The release {release.version} of the plugin {release.plugin_id} asks for {what}, {tail}."
            for what in more]


def _admit(snapshot: Snapshot, manifest, signature_text, artifact: bytes, label: str, config: Path,
           state, write_grant: bool | None = None, confirm_grant=None):
    """Classify and run doctor. A grant for another digest or signer is dropped.

    A yes writes one new grant for this release: requested permissions except
    ``order``, bound to the artifact digest and the signer key id. Anything
    short of an explicit yes writes no new grant.
    """
    path = install._revocation_store(config, state)
    try:
        trust = install.TrustStore(dict(snapshot.trusted_keys), revocation_store=path)
    except install.Refused as exc:
        raise install.InstallRefused(exc.code, detail=exc.detail) from None
    try:
        try:
            trust_name, signer, reason = trust.classify(manifest, signature_text)
        except install.Refused as exc:
            raise install.InstallRefused(exc.code, detail=exc.detail) from None
        grants = install._grants_kept(snapshot.grants, manifest, signer)
        if install._wants_grant(write_grant, confirm_grant, manifest):
            grants = dict(grants)
            grants[manifest.plugin_id] = install._grant_for_release(manifest, signer)
        loader = install.PluginLoader(trust, grants, snapshot.reserved(), install.CoreHealth())
        findings = loader.doctor(manifest.raw, signature_text, artifact, label)
    finally:
        trust.close()
    return trust_name, reason, grants, findings, signer


def _wants_grant(write_grant: bool | None, confirm, manifest) -> bool:
    """True only for an explicit yes. A missing answer, or any answer but yes, is no."""
    if write_grant is True:
        return True
    if write_grant is False or confirm is None:
        return False
    answer = confirm(list(manifest.permissions), list(install._DEVELOPER_CHECKS))
    return answer is True


def _grant_for_release(manifest, signer: str | None) -> Grant:
    """One grant: requested permissions except ``order``, bound to digest and signer.

    A grant with no signer is also bound to the manifest's developer key (``developer_key_id``):
    the loader refuses an unbound manual grant that asks for permissions (``grant_unbound``).
    """
    permissions = tuple(perm for perm in manifest.permissions if perm != "order")
    developer = install.key_id(manifest.developer_key) if signer is None else None
    return install.Grant(manifest.plugin_id, manifest.artifact_sha256, signer, permissions, developer_key_id=developer)


def _grants_kept(grants: dict, manifest, signer: str | None) -> dict:
    """Keep this plugin's grant only when the artifact digest and the signer still match."""
    kept = dict(grants)
    grant = kept.get(manifest.plugin_id)
    if grant is None:
        return kept
    if grant.artifact_sha256 != manifest.artifact_sha256 or grant.signer_key_id != signer:
        del kept[manifest.plugin_id]
    return kept


def _revocation_store(config: Path, state) -> str | None:
    """Return the revocation store, creating it only on a first install.

    A first install is all three of: the store file absent, no
    ``plugin-generations`` folder, and no ``plugins/install.json``. Creation
    goes through the public ``create_revocation_store`` (mode 0600) after the
    same folder checks the test fixture applies: a symlink, a non-directory,
    any group or other bit, or a directory that cannot be written is refused
    and the file is not created. The folder, when created, is mode 0700.

    Any other absent store is refused ``revocation_store_missing``. The detail
    names the profile state that blocks a new file. A symlink, or anything
    else that is not a regular file, at the store path is
    ``revocation_store_invalid``. Called under the profile lock. ``state``
    None has no directory to create into and does not create one.
    """
    if state is None:
        return None
    path = install.Path(state) / "plugin-security" / "revoked.sqlite3"
    try:
        if path.is_symlink():
            raise install._link_refusal(path, "revocation_store_invalid")
        if path.is_file():
            return str(path)
        if install._lexists(path):
            raise install.InstallRefused("revocation_store_invalid")
    except install.InstallRefused:
        raise
    except OSError as exc:
        raise install.InstallRefused("revocation_store_invalid", detail=type(exc).__name__) from None
    if not install._first_install(config, path):
        raise install.InstallRefused("revocation_store_missing", detail=install._blocked_store_state(config, path))
    install._create_first_store(path)
    return str(path)


def _first_install(config: Path, store: Path) -> bool:
    """True only when this profile has never had a store, a generation, or an install record."""
    if install._lexists(store):
        return False
    for suffix in ("-wal", "-shm", "-journal"):
        if install._lexists(install.Path(str(store) + suffix)):
            return False
    if install._lexists(config / "plugin-generations"):
        return False
    if install._lexists(config / "plugins" / "install.json"):
        return False
    return True


def _blocked_store_state(config: Path, store: Path) -> str:
    """Name the profile facts that make an absent store a refusal, not a first install."""
    names = []
    if install._lexists(config / "plugin-generations"):
        names.append("plugin-generations")
    if install._lexists(config / "plugins" / "install.json"):
        names.append("install.json")
    if install._lexists(store):
        names.append("revoked.sqlite3")
    for suffix in ("-wal", "-shm", "-journal"):
        if install._lexists(install.Path(str(store) + suffix)):
            names.append("revoked.sqlite3" + suffix)
    if not names:
        names.append("plugin-security/revoked.sqlite3")
    return " ".join(names)


def _create_first_store(path: Path) -> None:
    """Publish a checked 0600 store in a private directory only after initialization succeeds."""
    import sqlite3

    os = install.os
    directory = path.parent
    try:
        if directory.is_symlink() or (directory.exists() and not directory.is_dir()):
            raise install.InstallRefused("revocation_store_invalid")
        if directory.exists():
            info = directory.stat()
            if install.stat.S_IMODE(info.st_mode) & 0o077 or not os.access(directory, os.W_OK | os.X_OK):
                raise install.InstallRefused("revocation_store_invalid")
        install._make_profile_dirs(directory, "revocation_store_invalid")
        info = os.lstat(directory)
        if install.stat.S_ISLNK(info.st_mode) or not install.stat.S_ISDIR(info.st_mode):
            raise install.InstallRefused("revocation_store_invalid")
        if info.st_uid != os.geteuid() or install.stat.S_IMODE(info.st_mode) & 0o077:
            raise install.InstallRefused("revocation_store_invalid")
        from .stores import create_revocation_store
        try:
            create_revocation_store(str(path))
        except install.Refused as exc:
            raise install.InstallRefused(exc.code, detail=exc.detail) from None
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            os.fchmod(fd, 0o600)
            file_info = os.fstat(fd)
        finally:
            os.close(fd)
        if not install.stat.S_ISREG(file_info.st_mode) or install.stat.S_IMODE(file_info.st_mode) != 0o600:
            raise install.InstallRefused("revocation_store_invalid")
    except install.InstallRefused:
        raise
    except (OSError, sqlite3.Error) as exc:
        raise install.InstallRefused("revocation_store_invalid", detail=type(exc).__name__) from None


from . import install
from .install import Grant, InstallRefused, Snapshot
