import { describe, it, expect } from 'vitest';
import { remoteInstallerIssue } from './remoteInstaller';
describe('remote connector address',()=>{
 it('rejects local addresses and aliases',()=>{for(const url of ['http://127.0.0.1:8765','https://127.9.0.1','https://localhost','https://x.localhost','https://[::1]','https://[::ffff:127.0.0.1]','https://2130706433','https://0.0.0.0'])expect(remoteInstallerIssue(url)).not.toBe('');});
 it('requires a credential-free HTTPS origin',()=>{expect(remoteInstallerIssue('https://192.168.12.180:8766')).toBe('');expect(remoteInstallerIssue('https://dlp.example.com/api')).toBe('');for(const url of ['http://192.168.12.180:8766','https://user:secret@dlp.example.com','https://dlp.example.com/other','https://dlp.example.com/?x=1','bad'])expect(remoteInstallerIssue(url)).not.toBe('');});
});
