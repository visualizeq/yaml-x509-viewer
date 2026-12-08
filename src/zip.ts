/**
 * Minimal ZIP writer (store method, no compression).
 *
 * PEM files compress poorly, and adding a compression dependency is not worth
 * it; the store method keeps this dependency-free and the archives small
 * enough. Verified parseable by standard unzip implementations.
 *
 * ZIP format reference: APPNOTE.TXT (PKWARE), local file headers, central
 * directory, end-of-central-directory record.
 */

/** One file to include in the archive. */
export interface ZipEntry {
  /** File name inside the archive (may include path segments). */
  name: string;
  /** Raw bytes of the file. */
  data: Buffer;
}

/** CRC-32 (IEEE 802.3, polynomial 0xEDB88320) used by the ZIP format. */
function crc32(buf: Buffer): number {
  let c = ~0;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let k = 0; k < 8; k++) {
      c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
    }
  }
  return (~c) >>> 0;
}

/**
 * Build a ZIP archive (store method) from the given entries.
 * Returns the raw archive bytes.
 */
export function buildZip(entries: ZipEntry[]): Buffer {
  const chunks: Buffer[] = [];
  const central: Buffer[] = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBytes = Buffer.from(entry.name, 'utf8');
    const crc = crc32(entry.data);
    const size = entry.data.length;

    // Local file header: signature 0x04034b50, then fixed fields.
    const local = Buffer.alloc(30 + nameBytes.length);
    local.writeUInt32LE(0x04034b50, 0); // signature
    local.writeUInt16LE(20, 4); // version needed to extract
    local.writeUInt16LE(0x0800, 6); // general purpose bit flag (UTF-8 names)
    local.writeUInt16LE(0, 8); // compression method (0 = store)
    local.writeUInt16LE(0, 10); // last mod time
    local.writeUInt16LE(0, 12); // last mod date
    local.writeUInt32LE(crc, 14); // crc-32
    local.writeUInt32LE(size, 18); // compressed size
    local.writeUInt32LE(size, 22); // uncompressed size
    local.writeUInt16LE(nameBytes.length, 26); // file name length
    local.writeUInt16LE(0, 28); // extra field length
    nameBytes.copy(local, 30);
    chunks.push(local, entry.data);

    // Central directory header: signature 0x02014b50.
    const centralHeader = Buffer.alloc(46 + nameBytes.length);
    centralHeader.writeUInt32LE(0x02014b50, 0); // signature
    centralHeader.writeUInt16LE(20, 4); // version made by
    centralHeader.writeUInt16LE(20, 6); // version needed to extract
    centralHeader.writeUInt16LE(0x0800, 8); // general purpose bit flag
    centralHeader.writeUInt16LE(0, 10); // compression method
    centralHeader.writeUInt16LE(0, 12); // last mod time
    centralHeader.writeUInt16LE(0, 14); // last mod date
    centralHeader.writeUInt32LE(crc, 16); // crc-32
    centralHeader.writeUInt32LE(size, 20); // compressed size
    centralHeader.writeUInt32LE(size, 24); // uncompressed size
    centralHeader.writeUInt16LE(nameBytes.length, 28); // file name length
    centralHeader.writeUInt16LE(0, 30); // extra field length
    centralHeader.writeUInt16LE(0, 32); // file comment length
    centralHeader.writeUInt16LE(0, 34); // disk number start
    centralHeader.writeUInt16LE(0, 36); // internal file attributes
    centralHeader.writeUInt32LE(0, 38); // external file attributes
    centralHeader.writeUInt32LE(offset, 42); // relative offset of local header
    nameBytes.copy(centralHeader, 46);
    central.push(centralHeader);

    offset += local.length + entry.data.length;
  }

  // End of central directory record: signature 0x06054b50.
  const centralDirOffset = offset;
  let centralDirSize = 0;
  for (const c of central) centralDirSize += c.length;

  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); // signature
  end.writeUInt16LE(0, 4); // number of this disk
  end.writeUInt16LE(0, 6); // disk where central directory starts
  end.writeUInt16LE(entries.length, 8); // number of central records on this disk
  end.writeUInt16LE(entries.length, 10); // total number of central records
  end.writeUInt32LE(centralDirSize, 12); // size of central directory
  end.writeUInt32LE(centralDirOffset, 16); // offset of central directory
  end.writeUInt16LE(0, 20); // comment length

  return Buffer.concat([...chunks, ...central, end]);
}