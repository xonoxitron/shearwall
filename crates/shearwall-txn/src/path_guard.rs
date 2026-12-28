//! Scoped root-directory path containment and atomic temp-file + rename I/O.
//!
//! Strictly prevents path traversal (`..`), absolute escapes, NUL byte injection,
//! and symlink-following attacks within a transaction's `root_dir`.

use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::TxnError;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Resolves `rel_path` strictly inside `root_dir`, rejecting traversal (`..`),
/// absolute paths, NUL bytes, and any symlink along existing ancestor or leaf components.
pub fn resolve_scoped_path(root_dir: &Path, rel_path: &str) -> Result<PathBuf, TxnError> {
    if rel_path.is_empty() {
        return Err(TxnError::PathEscape {
            path: rel_path.to_string(),
            reason: String::from("relative path cannot be empty"),
        });
    }
    if rel_path.contains('\0') {
        return Err(TxnError::PathEscape {
            path: rel_path.to_string(),
            reason: String::from("path contains NUL byte"),
        });
    }

    let candidate = Path::new(rel_path);
    if candidate.is_absolute() {
        return Err(TxnError::PathEscape {
            path: rel_path.to_string(),
            reason: String::from("absolute target path rejected; must be relative to root_dir"),
        });
    }

    let canonical_root = fs::canonicalize(root_dir).map_err(|e| TxnError::io(root_dir, &e))?;
    if !canonical_root.is_dir() {
        return Err(TxnError::PathEscape {
            path: root_dir.display().to_string(),
            reason: String::from("root_dir must be an existing directory"),
        });
    }

    let mut clean_components: Vec<std::ffi::OsString> = Vec::new();
    for comp in candidate.components() {
        match comp {
            Component::Normal(seg) => clean_components.push(seg.to_os_string()),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(TxnError::PathEscape {
                    path: rel_path.to_string(),
                    reason: String::from("path traversal or root prefix component rejected"),
                });
            }
        }
    }

    if clean_components.is_empty() {
        return Err(TxnError::PathEscape {
            path: rel_path.to_string(),
            reason: String::from("normalized path resolved to root directory itself"),
        });
    }

    let mut current = canonical_root.clone();
    for seg in &clean_components {
        current.push(seg);
        if let Ok(meta) = fs::symlink_metadata(&current) {
            if meta.file_type().is_symlink() {
                return Err(TxnError::SymlinkEscape { path: current });
            }
            let canon = fs::canonicalize(&current).map_err(|e| TxnError::io(&current, &e))?;
            if !canon.starts_with(&canonical_root) {
                return Err(TxnError::PathEscape {
                    path: rel_path.to_string(),
                    reason: String::from("resolved component escaped root_dir boundary"),
                });
            }
        }
    }

    Ok(current)
}

/// Atomically writes `bytes` to `rel_path` inside `root_dir` via sibling temp-file,
/// `sync_all`, and atomic `rename`, creating missing non-symlink parent directories safely.
pub fn atomic_write_scoped(
    root_dir: &Path,
    rel_path: &str,
    bytes: &[u8],
) -> Result<PathBuf, TxnError> {
    let target = resolve_scoped_path(root_dir, rel_path)?;
    let Some(parent) = target.parent() else {
        return Err(TxnError::PathEscape {
            path: rel_path.to_string(),
            reason: String::from("target path has no parent directory"),
        });
    };

    fs::create_dir_all(parent).map_err(|e| TxnError::io(parent, &e))?;

    // Re-validate after creating parent directories to rule out symlink races.
    let verified_target = resolve_scoped_path(root_dir, rel_path)?;
    let Some(verified_parent) = verified_target.parent() else {
        return Err(TxnError::PathEscape {
            path: rel_path.to_string(),
            reason: String::from("verified target has no parent directory"),
        });
    };

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".shearwall.tmp.{}.{seq}", std::process::id());
    let tmp_path = verified_parent.join(tmp_name);

    let write_res = (|| -> Result<(), TxnError> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| TxnError::io(&tmp_path, &e))?;
        file.write_all(bytes)
            .map_err(|e| TxnError::io(&tmp_path, &e))?;
        file.sync_all().map_err(|e| TxnError::io(&tmp_path, &e))?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, &verified_target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(TxnError::io(&verified_target, &err));
    }

    Ok(verified_target)
}

/// Removes a file strictly inside `root_dir` after verifying containment and non-symlink status.
pub fn remove_scoped_file(root_dir: &Path, rel_path: &str) -> Result<bool, TxnError> {
    let target = resolve_scoped_path(root_dir, rel_path)?;
    if !target.exists() {
        return Ok(false);
    }
    fs::remove_file(&target).map_err(|e| TxnError::io(&target, &e))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(tag: &str) -> PathBuf {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "shearwall_path_guard_{}_{}_{}",
            tag,
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn rejects_traversal_and_absolute_paths() {
        let root = temp_root("traversal");
        assert!(matches!(
            resolve_scoped_path(&root, "../escape.conf"),
            Err(TxnError::PathEscape { .. })
        ));
        assert!(matches!(
            resolve_scoped_path(&root, "/etc/passwd"),
            Err(TxnError::PathEscape { .. })
        ));
        assert!(matches!(
            resolve_scoped_path(&root, "etc/foo\0bar"),
            Err(TxnError::PathEscape { .. })
        ));
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_escape() {
        use std::os::unix::fs::symlink;

        let root = temp_root("symlink_root");
        let outside = temp_root("symlink_outside");
        let link_path = root.join("etc");
        symlink(&outside, &link_path).unwrap();

        assert!(matches!(
            atomic_write_scoped(&root, "etc/pwned.conf", b"nope"),
            Err(TxnError::SymlinkEscape { .. })
        ));

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn atomic_write_and_remove_succeed_inside_root() {
        let root = temp_root("ok");
        let path = atomic_write_scoped(&root, "etc/sysctl.d/99-shearwall.conf", b"k=1\n").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"k=1\n");
        assert!(remove_scoped_file(&root, "etc/sysctl.d/99-shearwall.conf").unwrap());
        assert!(!path.exists());
        let _ = fs::remove_dir_all(&root);
    }
}
