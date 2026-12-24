import { parseLocal } from "./incident";
import { kinds, maxBytes, verify } from "./dual";

// Parse, validate and hash off the rendering thread. Return only one copy
// of the shared edge list, never the raw scorecard or its command/paths.
self.onmessage = async ({ data: file }: MessageEvent<File>) => {
  try {
    if (file.size > maxBytes) throw Error("File exceeds the 96 MB limit");
    const bytes = await file.arrayBuffer();
    const input = parseLocal(new TextDecoder("utf-8", { fatal: true }).decode(bytes)) as Record<
      string,
      unknown
    >;
    if (input && Object.hasOwn(input, "version") && kinds.includes(input.version as string)) {
      self.postMessage({ artifact: await verify(input) });
    } else {
      if (file.size > 40_000_000) throw Error("Legacy files are limited to 40 MB");
      self.postMessage({ input, bytes }, { transfer: [bytes] });
    }
  } catch (e) {
    self.postMessage({
      error:
        e instanceof SyntaxError || e instanceof TypeError
          ? "Invalid JSON or encoding"
          : e instanceof Error
            ? e.message
            : "Unable to read file",
    });
  }
};
