import { spawn } from 'node:child_process';
import path from 'node:path';
import type { ParsedAttachmentMeta, ParsedEmailData } from '../types.ts';

const WORKER_PATH = path.resolve(process.cwd(), 'backend', 'python', 'email_forensics.py');

let resolvedPythonCmd: string | null = null;

async function detectPythonCmd(): Promise<string> {
  if (resolvedPythonCmd) return resolvedPythonCmd;
  const candidates = process.platform === 'win32' ? ['python', 'py', 'python3'] : ['python3', 'python'];
  for (const cmd of candidates) {
    const ok = await new Promise<boolean>((resolve) => {
      const child = spawn(cmd, ['--version'], { shell: false });
      child.on('error', () => resolve(false));
      child.on('close', (code) => resolve(code === 0));
    });
    if (ok) {
      resolvedPythonCmd = cmd;
      return cmd;
    }
  }
  throw new Error('Python 3 runtime not found on PATH. Please install Python 3.10+ to run MIME forensics.');
}

async function runWorker<T>(payload: Record<string, unknown>, timeoutMs = 15000): Promise<T> {
  const pythonCmd = await detectPythonCmd();
  return new Promise<T>((resolve, reject) => {
    const child = spawn(pythonCmd, [WORKER_PATH], {
      shell: false,
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let totalBytes = 0;
    const maxOutputBytes = 25 * 1024 * 1024;
    let settled = false;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        child.kill('SIGKILL');
        reject(new Error(`Python forensics worker timed out after ${timeoutMs}ms`));
      }
    }, timeoutMs);

    child.stdout.on('data', (chunk: Buffer) => {
      totalBytes += chunk.length;
      if (totalBytes > maxOutputBytes) {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          child.kill('SIGKILL');
          reject(new Error('Python forensics worker output exceeded safety buffer limit.'));
        }
        return;
      }
      stdoutChunks.push(chunk);
    });

    child.stderr.on('data', (chunk: Buffer) => {
      stderrChunks.push(chunk);
    });

    child.on('error', (err) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(err);
      }
    });

    child.on('close', (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (code !== 0) {
        const stderr = Buffer.concat(stderrChunks).toString('utf8').slice(0, 500);
        reject(new Error(`Python forensics worker exited with code ${code}: ${stderr}`));
        return;
      }
      try {
        const parsed = JSON.parse(Buffer.concat(stdoutChunks).toString('utf8')) as T;
        resolve(parsed);
      } catch (e) {
        reject(new Error(`Invalid JSON output from Python forensics worker: ${(e as Error).message}`));
      }
    });

    child.stdin.write(JSON.stringify(payload));
    child.stdin.end();
  });
}

export async function checkPythonAvailability(): Promise<{ available: boolean; command: string | null; version: string | null }> {
  try {
    const cmd = await detectPythonCmd();
    const version = await new Promise<string | null>((resolve) => {
      const child = spawn(cmd, ['--version'], { shell: false });
      const out: Buffer[] = [];
      child.stdout.on('data', (d: Buffer) => out.push(d));
      child.stderr.on('data', (d: Buffer) => out.push(d));
      child.on('close', () => resolve(Buffer.concat(out).toString('utf8').trim() || null));
      child.on('error', () => resolve(null));
    });
    return { available: true, command: cmd, version };
  } catch {
    return { available: false, command: null, version: null };
  }
}

export async function parseEmailWithPython(rawBuffer: Buffer): Promise<ParsedEmailData> {
  return runWorker<ParsedEmailData>({
    mode: 'email',
    raw_base64: rawBuffer.toString('base64'),
  });
}

export async function analyzeAttachmentWithPython(
  rawBuffer: Buffer,
  filename: string,
  declaredMime: string
): Promise<ParsedAttachmentMeta> {
  return runWorker<ParsedAttachmentMeta>({
    mode: 'attachment',
    raw_base64: rawBuffer.toString('base64'),
    filename,
    declared_mime: declaredMime,
  });
}
