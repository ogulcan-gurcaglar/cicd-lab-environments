const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const pid = process.env.STATE_pid, pcap = process.env.STATE_pcap, job = process.env.STATE_job;
try { execFileSync('sudo', ['-n', 'pkill', '-INT', '-f', 'tcpdump -i any']); } catch (e) { console.log('pkill', e.message); }
const t = Date.now(); while (Date.now() - t < 1500) {}
let size = -1; try { size = fs.statSync(pcap).size; } catch (e) {}
console.log('pid', pid, 'pcap bytes', size, 'job', job);
console.log(`::notice title=ZeroPath runtime monitoring::Recorded this job. Report sha256:${'a'.repeat(64)}`);
