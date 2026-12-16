import http from 'node:http';

const port = Number(process.env.PORT) || 3000;
const host = '0.0.0.0';

const payload = {
  name: 'zipR',
  version: '0.1.0',
  status: 'ok',
  repository: 'https://github.com/ARYAN007H/zipR',
  runtime: 'native-rust-gpui',
  note: 'Native Rust + GPUI desktop archive manager; GitHub Actions builds cross-platform binaries.',
  supported_formats_count: 59,
  highlights: [
    'Full 7-Zip format parity (archives, streams, installers, ISO/DMG/NTFS/EXT/SquashFS/VHDX/QCOW2)',
    'Clean-room RAR4 & RAR5 parser/extractor (independent of UnRAR license)',
    'Native .zipr chunk-indexed container (O(1) tail directory, BLAKE3, dedup, Argon2id + XChaCha20-Poly1305)',
    'Zed-inspired dark Obsidian GPUI workbench with split-pane instant previews',
  ],
  crates: [
    'zipr-core',
    'zipr-codecs',
    'zipr-format',
    'zipr-rar',
    'zipr-formats',
    'zipr-cli',
    'zipr-app',
  ],
};

const body = JSON.stringify(payload, null, 2);

const server = http.createServer((req, res) => {
  if (req.url === '/health') {
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ ok: true, name: 'zipR', version: '0.1.0' }));
    return;
  }

  res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(body);
});

server.listen(port, host, () => {
  console.log(`zipR JSON status server listening on http://${host}:${port}`);
});
