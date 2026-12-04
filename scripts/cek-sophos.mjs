// Jalankan skill Sophos Professional (NetAdmin) secara langsung dan perbarui laporan.
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const res = spawnSync(process.execPath, [path.join(here, 'cek-semua.mjs'), '--skill=sophos-pro'], {
  stdio: 'inherit',
});
process.exit(res.status ?? 1);
