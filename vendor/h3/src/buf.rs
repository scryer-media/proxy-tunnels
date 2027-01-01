use std::collections::VecDeque;
use std::io::IoSlice;

use bytes::{Buf, Bytes, BytesMut};

#[derive(Debug)]
pub(crate) struct BufList<T> {
    bufs: VecDeque<T>,
    // Bytes held in `bufs`, kept up to date by every method that changes them,
    // so `remaining()` costs the same however many chunks there are.
    remaining: usize,
}

impl<T: Buf> BufList<T> {
    pub(crate) fn new() -> BufList<T> {
        BufList {
            bufs: VecDeque::new(),
            remaining: 0,
        }
    }

    #[inline]
    #[allow(dead_code)]
    pub(crate) fn push(&mut self, buf: T) {
        debug_assert!(buf.has_remaining());
        self.remaining += buf.remaining();
        self.bufs.push_back(buf);
    }

    pub fn cursor(&self) -> Cursor<'_, T> {
        Cursor {
            buf: self,
            pos_total: 0,
            index: 0,
            pos_front: 0,
        }
    }
}

impl BufList<Bytes> {
    pub fn take_first_chunk(&mut self) -> Option<Bytes> {
        let chunk = self.bufs.pop_front()?;
        self.remaining -= chunk.len();
        Some(chunk)
    }

    pub fn take_chunk(&mut self, max_len: usize) -> Option<Bytes> {
        let chunk = self
            .bufs
            .front_mut()
            .map(|chunk| chunk.split_to(usize::min(max_len, chunk.remaining())));

        if let Some(chunk) = &chunk {
            self.remaining -= chunk.len();
        }

        if let Some(front) = self.bufs.front() {
            if front.remaining() == 0 {
                let _ = self.bufs.pop_front();
            }
        }
        chunk
    }

    pub fn push_bytes<T>(&mut self, buf: &mut T)
    where
        T: Buf,
    {
        debug_assert!(buf.has_remaining());
        let chunk = buf.copy_to_bytes(buf.remaining());
        self.remaining += chunk.len();
        self.bufs.push_back(chunk)
    }

    /// Joins the last chunk with the ones before it that are not longer.
    ///
    /// Chunk lengths then strictly decrease, so the number of chunks held grows
    /// with the square root of the bytes held, not with how finely the peer cut
    /// them. A joined chunk no longer keeps the packets it came from alive. A byte
    /// is copied once on arrival, then only into a chunk of at least twice the
    /// length of its own.
    pub fn join_tail(&mut self) {
        let mut joined = 0;
        let mut count = 0;
        for chunk in self.bufs.iter().rev() {
            if count > 0 && chunk.len() > joined {
                break;
            }
            joined += chunk.len();
            count += 1;
        }
        if count < 2 {
            return;
        }
        let mut whole = BytesMut::with_capacity(joined);
        for chunk in self.bufs.drain(self.bufs.len() - count..) {
            whole.extend_from_slice(&chunk);
        }
        self.bufs.push_back(whole.freeze());
    }
}

#[cfg(test)]
impl<T: Buf> From<T> for BufList<T> {
    fn from(b: T) -> Self {
        let mut buf = Self::new();
        buf.push(b);
        buf
    }
}

impl<T: Buf> Buf for BufList<T> {
    #[inline]
    fn remaining(&self) -> usize {
        self.remaining
    }

    #[inline]
    fn chunk(&self) -> &[u8] {
        self.bufs.front().map(Buf::chunk).unwrap_or_default()
    }

    #[inline]
    fn advance(&mut self, mut cnt: usize) {
        while cnt > 0 {
            {
                let front = &mut self.bufs[0];
                let rem = front.remaining();
                if rem > cnt {
                    front.advance(cnt);
                    self.remaining -= cnt;
                    return;
                } else {
                    front.advance(rem);
                    self.remaining -= rem;
                    cnt -= rem;
                }
            }
            self.bufs.pop_front();
        }
    }

    #[inline]
    fn chunks_vectored<'t>(&'t self, dst: &mut [IoSlice<'t>]) -> usize {
        if dst.is_empty() {
            return 0;
        }
        let mut vecs = 0;
        for buf in &self.bufs {
            vecs += buf.chunks_vectored(&mut dst[vecs..]);
            if vecs == dst.len() {
                break;
            }
        }
        vecs
    }
}

pub struct Cursor<'a, B> {
    buf: &'a BufList<B>,
    pos_total: usize, // position amongst all bytes
    pos_front: usize, // position in the current front buffer
    index: usize,     // current front buffer index
}

impl<'a, B: Buf> Cursor<'a, B> {
    pub fn position(&self) -> usize {
        self.pos_total
    }
}

impl<'a, B: Buf> Buf for Cursor<'a, B> {
    #[inline]
    fn remaining(&self) -> usize {
        self.buf.remaining() - self.pos_total
    }

    #[inline]
    fn chunk(&self) -> &[u8] {
        &self.buf.bufs[self.index].chunk()[self.pos_front..]
    }

    #[inline]
    fn advance(&mut self, mut cnt: usize) {
        assert!(cnt <= self.buf.remaining() - self.pos_total);
        while cnt > 0 {
            {
                let front = &self.buf.bufs[self.index];
                let rem = front.remaining() - self.pos_front;
                if rem > cnt {
                    self.pos_total += cnt;
                    self.pos_front += cnt;
                    return;
                } else {
                    self.pos_total += rem;
                    self.pos_front = 0;
                    cnt -= rem;
                }
            }
            self.index += 1;
        }
    }

    #[inline]
    fn chunks_vectored<'t>(&'t self, dst: &mut [IoSlice<'t>]) -> usize {
        self.buf.chunks_vectored(dst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    #[test]
    fn cursor_advance() {
        let buf = BufList::from(Bytes::from_static(&[1u8, 2, 3, 4]));
        let mut cur = buf.cursor();
        cur.advance(2);
        assert_eq!(cur.remaining(), 2);
        cur.advance(2);
        assert_eq!(cur.remaining(), 0);
    }

    #[test]
    fn remaining_follows_every_change() {
        let held = |buf: &BufList<Bytes>| buf.bufs.iter().map(Bytes::len).sum::<usize>();
        let mut buf = BufList::new();
        buf.push(Bytes::from_static(b"abcd"));
        buf.push_bytes(&mut Bytes::from_static(b"efg"));
        buf.push_bytes(&mut Bytes::from_static(b"hi"));
        assert_eq!((buf.remaining(), held(&buf)), (9, 9));
        buf.advance(1);
        assert_eq!((buf.remaining(), held(&buf)), (8, 8));
        assert_eq!(buf.take_chunk(2).as_deref(), Some(&b"bc"[..]));
        assert_eq!((buf.remaining(), held(&buf)), (6, 6));
        buf.advance(2);
        assert_eq!((buf.remaining(), held(&buf)), (4, 4));
        assert_eq!(buf.take_first_chunk().as_deref(), Some(&b"fg"[..]));
        assert_eq!((buf.remaining(), held(&buf)), (2, 2));
        buf.advance(2);
        assert_eq!((buf.remaining(), held(&buf)), (0, 0));
        assert_eq!(buf.take_first_chunk(), None);
    }

    #[test]
    fn join_tail_keeps_bytes_and_few_chunks() {
        let mut buf = BufList::new();
        for byte in 0..=255u8 {
            buf.push_bytes(&mut Bytes::copy_from_slice(&[byte]));
            buf.join_tail();
        }
        assert_eq!(buf.bufs.len(), 1);
        assert_eq!(buf.remaining(), 256);
        assert!(buf.copy_to_bytes(256).iter().copied().eq(0..=255u8));
    }
}
