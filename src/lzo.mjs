// SquashFS uses raw LZO1X blocks, not lzop containers or LZO-RLE.
// Stream format: https://docs.kernel.org/staging/lzo.html
export function decodeLzo(input, output) {
  let src = 0, dst = 0, literals = 0;

  function invalid() {
    throw new Error('Invalid or truncated SquashFS LZO block');
  }

  function byte() {
    if (src >= input.length) invalid();
    return input[src++];
  }

  function length(op, mask) {
    if (op & mask) return op & mask;
    let n = mask, extra;
    while ((extra = byte()) === 0) {
      n += 255;
      if (n > output.length) invalid();
    }
    return n + extra;
  }

  function copy(n) {
    if (src + n > input.length || dst + n > output.length) invalid();
    literals = n;
    if (n > 3) {
      output.set(input.subarray(src, src + n), dst);
      src += n;
      dst += n;
    } else {
      while (n--) output[dst++] = input[src++];
    }
  }

  if (input[0] > 17) copy(byte() - 17);
  for (;;) {
    const op = byte();
    let n, distance, tail = op & 3;
    if (op < 16) {
      if (!literals) {
        copy(3 + length(op, 15));
        continue;
      }
      n = literals < 4 ? 2 : 3;
      distance = (literals < 4 ? 1 : 2049) + (op >> 2) + (byte() << 2);
    } else if (op < 64) {
      n = 2 + length(op, op < 32 ? 7 : 31);
      const operand = byte() | (byte() << 8);
      tail = operand & 3;
      distance = (operand >> 2) + (op < 32 ? 16384 + ((op & 8) << 11) : 1);
      if (op < 32 && distance === 16384) {
        if (op !== 17 || operand !== 0 || src !== input.length) invalid();
        return dst;
      }
    } else {
      n = 1 + (op >> 5);
      distance = 1 + ((op >> 2) & 7) + (byte() << 3);
    }
    if (distance > dst || dst + n > output.length) invalid();
    // Matches may overlap: later bytes then depend on earlier bytes of this match.
    for (let end = dst + n; dst < end; dst++) output[dst] = output[dst - distance];
    copy(tail);
  }
}
