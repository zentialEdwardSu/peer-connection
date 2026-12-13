use std::{fs::File, io, os::fd::OwnedFd, path::Path};

use rustix::fs::{self, AtFlags, Dir, FileType, Mode, OFlags, Stat};

const PAGE_ROWS: usize = 12;
const MAX_DEPTH: usize = 16;

pub struct Browser {
    stack: Vec<Directory>,
    rows: Vec<Row>,
    next_id: u64,
}

struct Directory {
    fd: OwnedFd,
    name: String,
}

pub struct Row {
    pub id: u64,
    pub name: String,
    pub directory: bool,
    stat: Stat,
}

pub struct Page<'a> {
    pub name: &'a str,
    pub more: bool,
    pub rows: &'a [Row],
}

impl Browser {
    pub fn open(root: &Path) -> io::Result<Self> {
        let fd = fs::open(root, dir_flags(), Mode::empty())?;
        Ok(Self {
            stack: vec![Directory {
                fd,
                name: "documents".to_owned(),
            }],
            rows: Vec::new(),
            next_id: 1,
        })
    }

    pub fn page(&mut self, page: usize) -> io::Result<Page<'_>> {
        let skip = page
            .checked_mul(PAGE_ROWS)
            .filter(|skip| *skip <= 24_576)
            .ok_or(io::ErrorKind::InvalidInput)?;
        self.rows.clear();
        let here = self.stack.last().expect("root documents FD");
        let mut found = 0;
        let mut more = false;
        for entry in Dir::read_from(&here.fd)? {
            let entry = entry?;
            let Ok(name) = entry.file_name().to_str() else {
                continue;
            };
            if !visible_name(name) {
                continue;
            }
            let stat = match fs::statat(&here.fd, entry.file_name(), AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) => stat,
                Err(rustix::io::Errno::NOENT) => continue,
                Err(error) => return Err(error.into()),
            };
            let file_type = FileType::from_raw_mode(stat.st_mode);
            if file_type != FileType::Directory
                && (file_type != FileType::RegularFile || demo_core::book::kind(name).is_err())
            {
                continue;
            }
            found += 1;
            if found <= skip {
                continue;
            }
            if self.rows.len() == PAGE_ROWS {
                more = true;
                break;
            }
            self.rows.push(Row {
                id: self.next_id,
                name: name.to_owned(),
                directory: file_type == FileType::Directory,
                stat,
            });
            self.next_id = self
                .next_id
                .checked_add(1)
                .ok_or(io::ErrorKind::InvalidData)?;
        }
        Ok(Page {
            name: &here.name,
            more,
            rows: &self.rows,
        })
    }

    pub fn enter(&mut self, id: u64) -> io::Result<()> {
        if self.stack.len() == MAX_DEPTH {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "document hierarchy is too deep",
            ));
        }
        let (name, fd) = self.open_row(id, true)?;
        self.stack.push(Directory { fd, name });
        self.rows.clear();
        Ok(())
    }

    pub fn up(&mut self) {
        if self.stack.len() > 1 {
            self.stack.pop();
        }
        self.rows.clear();
    }

    pub fn book(&self, id: u64) -> io::Result<(String, File)> {
        let (name, fd) = self.open_row(id, false)?;
        Ok((name, File::from(fd)))
    }

    fn open_row(&self, id: u64, directory: bool) -> io::Result<(String, OwnedFd)> {
        let row = self
            .rows
            .iter()
            .find(|row| row.id == id && row.directory == directory)
            .ok_or(io::ErrorKind::NotFound)?;
        let here = self.stack.last().expect("root documents FD");
        let flags = if directory {
            dir_flags()
        } else {
            // NONBLOCK avoids hanging if a listed regular file was swapped for a FIFO.
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK
        };
        let fd = fs::openat(&here.fd, row.name.as_str(), flags, Mode::empty())?;
        let actual = fs::fstat(&fd)?;
        if actual.st_ino != row.stat.st_ino
            || actual.st_dev != row.stat.st_dev
            || FileType::from_raw_mode(actual.st_mode) != FileType::from_raw_mode(row.stat.st_mode)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "document entry changed",
            ));
        }
        Ok((row.name.clone(), fd))
    }
}

fn visible_name(name: &str) -> bool {
    !name.starts_with('.')
        && !name.is_empty()
        && name.len() <= 255
        && name.chars().all(|c| {
            !c.is_control() && !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
}

fn dir_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn only_current_directory_fd_and_safe_books_are_selectable() {
        let documents = tempfile::tempdir().unwrap();
        let root = documents.path();
        std::fs::create_dir(root.join("books")).unwrap();
        std::fs::write(root.join("test.pdf"), b"book").unwrap();
        std::fs::write(root.join("app.sh"), b"script").unwrap();
        symlink("books", root.join("alias")).unwrap();
        symlink("test.pdf", root.join("link.pdf")).unwrap();
        let mut browser = Browser::open(root).unwrap();
        let rows = browser.page(0).unwrap().rows;
        assert_eq!(rows.len(), 2);
        let folder = rows.iter().find(|row| row.directory).unwrap().id;
        let book = rows.iter().find(|row| !row.directory).unwrap().id;
        assert!(browser.book(book).is_ok());
        std::fs::rename(root.join("test.pdf"), root.join("old.pdf")).unwrap();
        std::fs::write(root.join("test.pdf"), b"replacement").unwrap();
        assert!(browser.book(book).is_err());
        browser.enter(folder).unwrap();
        assert!(browser.book(book).is_err());
        assert!(browser.page(0).unwrap().rows.is_empty());
        browser.up();
        assert_eq!(browser.page(0).unwrap().rows.len(), 3);
    }
}
