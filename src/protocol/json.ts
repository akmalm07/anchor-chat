import { utf8 } from "./encoding";
import { MAX_FRAME_BYTES } from "./wire";

export class JsonLimitError extends Error {}

export function parseJsonFrame(data: unknown): unknown {
  if (typeof data !== "string") throw new Error("Expected a text WebSocket frame.");
  if (data.length > MAX_FRAME_BYTES || utf8(data).byteLength > MAX_FRAME_BYTES) {
    throw new JsonLimitError("WebSocket frame is too large.");
  }
  return JSON.parse(data);
}

export async function parseJsonStream(body: ReadableStream<Uint8Array>, limit: number): Promise<unknown> {
  const reader = body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let bytes = 0;
  let text = "";
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) return JSON.parse(text + decoder.decode());
      bytes += value.byteLength;
      if (bytes > limit) throw new JsonLimitError("JSON body is too large.");
      text += decoder.decode(value, { stream: true });
    }
  } catch (error) {
    void reader.cancel().catch(() => {});
    throw error;
  } finally {
    reader.releaseLock();
  }
}
