use std::io::{self, Write};

pub(crate) struct Bytes {
    data: Vec<u8>,
    limit: usize,
}

impl Bytes {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            data: Vec::new(),
            limit,
        }
    }

    pub(crate) fn with_capacity(limit: usize, capacity: usize) -> io::Result<Self> {
        let mut bytes = Self::new(limit);
        bytes
            .data
            .try_reserve_exact(capacity.min(limit))
            .map_err(io::Error::other)?;
        Ok(bytes)
    }

    pub(crate) fn remaining(&self) -> usize {
        self.limit - self.data.len()
    }

    pub(crate) fn into_vec(self) -> Vec<u8> {
        self.data
    }
}

impl Write for Bytes {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.len() > self.remaining() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "input exceeds byte limit",
            ));
        }
        let length = self.data.len() + input.len();
        if length > self.data.capacity() {
            let capacity = length
                .max(self.data.capacity().saturating_mul(2))
                .min(self.limit);
            self.data
                .try_reserve_exact(capacity - self.data.len())
                .map_err(io::Error::other)?;
        }
        self.data.extend_from_slice(input);
        Ok(input.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_write_preserves_the_existing_buffer() {
        let mut bytes = Bytes::new(5);
        bytes.write_all(b"abc").unwrap();
        assert_eq!(
            bytes.write_all(b"def").unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        bytes.write_all(b"de").unwrap();
        assert_eq!(bytes.into_vec(), b"abcde");
    }
}
