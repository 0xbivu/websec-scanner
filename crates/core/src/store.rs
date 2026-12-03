use std::{io, path::PathBuf};

use serde::Serialize;
use tokio::{fs, io::AsyncWriteExt};
use uuid::Uuid;

use crate::StoredScan;

#[derive(Clone)]
pub struct Store {
    directory: PathBuf,
}

impl Store {
    pub async fn open(directory: PathBuf) -> io::Result<Self> {
        fs::create_dir_all(&directory).await?;
        let check = directory.join(format!(".write-test-{}", Uuid::new_v4()));
        fs::File::create(&check).await?;
        fs::remove_file(&check).await?;
        Ok(Self { directory })
    }

    pub async fn recent(&self, limit: usize) -> io::Result<Vec<(Uuid, StoredScan)>> {
        let mut files = fs::read_dir(&self.directory).await?;
        let mut rows = Vec::new();
        while let Some(file) = files.next_entry().await? {
            let path = file.path();
            let Some(id) = path
                .file_stem()
                .and_then(|part| part.to_str())
                .and_then(|part| Uuid::parse_str(part).ok())
            else {
                continue;
            };
            if path.extension().is_some_and(|ext| ext == "json")
                && file.file_type().await?.is_file()
            {
                rows.push((file.metadata().await?.modified()?, id, path));
            }
        }
        rows.sort_unstable_by_key(|(modified, ..)| *modified);
        let mut scans = Vec::new();
        for (_, id, path) in rows.into_iter().rev() {
            let record = fs::read(&path)
                .await
                .and_then(|bytes| serde_json::from_slice(&bytes).map_err(io::Error::other));
            match record {
                Ok(record) => scans.push((id, record)),
                Err(error) => eprintln!("Could not load scan {id} from disk: {error}"),
            }
            if scans.len() == limit {
                break;
            }
        }
        scans.reverse();
        Ok(scans)
    }

    pub async fn save(&self, id: Uuid, scan: &StoredScan) -> io::Result<()> {
        let temporary = self.directory.join(format!("{id}.tmp"));
        let path = self.directory.join(format!("{id}.json"));
        let bytes = serde_json::to_vec(scan).map_err(io::Error::other)?;
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options.open(&temporary).await?;
        let written = async {
            file.write_all(&bytes).await?;
            file.sync_all().await?;
            drop(file);
            fs::rename(&temporary, &path).await
        }
        .await;
        if written.is_err() {
            let _ = fs::remove_file(&temporary).await;
        }
        written
    }

    pub async fn audit_request(&self, id: Uuid, request: &impl Serialize) -> io::Result<()> {
        let mut line = serde_json::to_vec(request).map_err(io::Error::other)?;
        line.push(b'\n');
        let mut options = fs::OpenOptions::new();
        options.append(true).create(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options
            .open(self.directory.join(format!("{id}.jsonl")))
            .await?;
        file.write_all(&line).await?;
        file.sync_data().await
    }
}
