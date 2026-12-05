use super::messages::Message;
use anyhow::{Context, Result};
use bytes::BytesMut;
use tokio_util::codec::{Decoder, Encoder, LengthDelimitedCodec};

pub const MAX_PROTOCOL_FRAME_BYTES: usize = 1024 * 1024;

pub struct WireNetCodec {
    length_codec: LengthDelimitedCodec,
}

impl Default for WireNetCodec {
    fn default() -> Self {
        Self::new()
    }
}

impl WireNetCodec {
    pub fn new() -> Self {
        Self {
            length_codec: LengthDelimitedCodec::builder()
                .max_frame_length(MAX_PROTOCOL_FRAME_BYTES)
                .new_codec(),
        }
    }
}

impl Decoder for WireNetCodec {
    type Item = Message;
    type Error = anyhow::Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>> {
        match self.length_codec.decode(src)? {
            Some(frame) => {
                let msg = serde_json::from_slice(&frame)
                    .context("Failed to deserialize WireNet protocol message")?;
                Ok(Some(msg))
            }
            None => Ok(None),
        }
    }
}

impl Encoder<Message> for WireNetCodec {
    type Error = anyhow::Error;

    fn encode(&mut self, item: Message, dst: &mut BytesMut) -> Result<()> {
        let serialized =
            serde_json::to_vec(&item).context("Failed to serialize WireNet protocol message")?;
        self.length_codec.encode(serialized.into(), dst)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_oversized_control_frame() {
        let mut codec = WireNetCodec::default();
        let mut buf = BytesMut::new();
        buf.extend_from_slice(&((MAX_PROTOCOL_FRAME_BYTES + 1) as u32).to_be_bytes());
        buf.extend_from_slice(&[b'{'; 16]);
        assert!(codec.decode(&mut buf).is_err());
    }
}
