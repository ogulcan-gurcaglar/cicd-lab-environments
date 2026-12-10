const { spawn, execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const job = process.env['INPUT_JOB-ID'];
console.log('job-id input:', JSON.stringify(job), 'container?', fs.existsSync('/.dockerenv'));
const pcap = path.join(process.env.RUNNER_TEMP, 'zp.pcap');
const child = spawn('sudo', ['-n', 'tcpdump', '-i', 'any', '-U', '-n', '-w', pcap, 'udp port 53 or (tcp[tcpflags] & tcp-syn != 0 and tcp[tcpflags] & tcp-ack == 0) or (tcp port 443 and tcp[((tcp[12:1] & 0xf0) >> 2):1] = 0x16)'], { detached: true, stdio: 'ignore' });
child.unref();
fs.appendFileSync(process.env.GITHUB_STATE, `pid=${child.pid}\npcap=${pcap}\njob=${job}\n`);
const t = Date.now(); while (Date.now() - t < 1500) {}
console.log('tcpdump pid', child.pid, execFileSync('ps', ['-o', 'pid,user,cmd', '-p', String(child.pid)]).toString());
