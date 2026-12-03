//! Collecte et hachage des preuves : SHA-256 et MD5 en une seule lecture, en parallèle.

use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;

use md5::Md5;
use sha2::{Digest, Sha256};

const BLOCK: usize = 1 << 20;

#[derive(Debug, Clone)]
pub struct Hashed {
    pub path: PathBuf,
    pub size: u64,
    pub sha256: String,
    pub md5: String,
    pub hashed_at: String,
}

/// (taille, sha256, md5) d'un fichier, lu une seule fois par blocs de 1 Mo.
pub fn hash_file(path: &Path) -> io::Result<(u64, String, String)> {
    let mut file = File::open(path)?;
    let mut buf = vec![0u8; BLOCK];
    let (mut sha, mut md5, mut size) = (Sha256::new(), Md5::new(), 0u64);
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        sha.update(&buf[..n]);
        md5.update(&buf[..n]);
        size += n as u64;
    }
    Ok((size, format!("{:x}", sha.finalize()), format!("{:x}", md5.finalize())))
}

/// Fichiers ordinaires sous `root`, triés. Les liens ne sont pas suivis : une preuve qui
/// pointe hors de son dossier ne doit pas faire hacher, ni analyser, un autre fichier.
pub fn collect(root: &Path) -> io::Result<Vec<PathBuf>> {
    let root = std::fs::canonicalize(root)?;
    if root.is_file() {
        return Ok(vec![root]);
    }
    let mut files: Vec<PathBuf> = walkdir::WalkDir::new(&root)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
        .map(|e| e.into_path())
        .collect();
    files.sort();
    Ok(files)
}

/// Hache les fichiers sur `threads` fils ; l'ordre du résultat est celui de l'entrée.
pub type HashResult = Result<Hashed, (PathBuf, String)>;

pub fn hash_all(files: &[PathBuf], threads: usize, cancel: &AtomicBool) -> Vec<HashResult> {
    let next = AtomicUsize::new(0);
    let slots: Vec<Mutex<Option<HashResult>>> = files.iter().map(|_| Mutex::new(None)).collect();
    std::thread::scope(|scope| {
        for _ in 0..threads.max(1) {
            scope.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= files.len() || cancel.load(Ordering::Relaxed) {
                    break;
                }
                let path = &files[i];
                let result = hash_file(path)
                    .map(|(size, sha256, md5)| Hashed {
                        path: path.clone(),
                        size,
                        sha256,
                        md5,
                        hashed_at: crate::util::now(),
                    })
                    .map_err(|e| (path.clone(), e.to_string()));
                *slots[i].lock().unwrap() = Some(result);
            });
        }
    });
    slots.into_iter().filter_map(|s| s.into_inner().unwrap()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_match_reference_vectors() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("abc.txt");
        std::fs::write(&f, b"abc").unwrap();
        let (size, sha, md5) = hash_file(&f).unwrap();
        assert_eq!(size, 3);
        assert_eq!(sha, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(md5, "900150983cd24fb0d6963f7d28e17f72");
    }

    #[test]
    fn parallel_hashing_keeps_input_order() {
        let dir = tempfile::tempdir().unwrap();
        let files: Vec<PathBuf> = (0..40)
            .map(|i| {
                let p = dir.path().join(format!("{i:02}.bin"));
                std::fs::write(&p, vec![i as u8; 3000 + i]).unwrap();
                p
            })
            .collect();
        let out = hash_all(&files, 8, &AtomicBool::new(false));
        let got: Vec<PathBuf> = out.into_iter().map(|r| r.unwrap().path).collect();
        assert_eq!(got, files);
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("vrai.txt"), b"x").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", dir.path().join("lien")).unwrap();
        let files = collect(dir.path()).unwrap();
        assert_eq!(files.len(), 1);
        assert!(files[0].ends_with("vrai.txt"));
    }
}
