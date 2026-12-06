/**
 * Browser test page. It runs the shared conformance cases and the cross-runtime
 * interoperability checks against the WebAssembly module inside a real browser and
 * posts the outcome to the runner (`scripts/run-browser-tests.mjs`).
 */

import { loadWasmBackend, type WasmGlue } from '../src/wasm.js';
import { conformanceCases, type V1Vectors } from '../test/conformance/cases.js';
import {
  consumeBundle,
  fromHexString,
  produceBundle,
  type InteropBundle,
} from '../test/conformance/interop.js';

interface VectorFile {
  readonly password: string;
  readonly message: string;
  readonly context: string;
  readonly files: Readonly<Record<string, string>>;
}

interface CaseResult {
  readonly name: string;
  readonly status: 'PASS' | 'FAIL';
  readonly detail: string;
}

const results: CaseResult[] = [];
const logElement = document.getElementById('log');

function log(line: string): void {
  if (logElement) {
    logElement.textContent = `${logElement.textContent}\n${line}`;
  }
}

async function record(name: string, run: () => Promise<void>): Promise<void> {
  try {
    await run();
    results.push({ name, status: 'PASS', detail: '' });
  } catch (error) {
    const detail = error instanceof Error ? error.message : 'non-Error thrown';
    results.push({ name, status: 'FAIL', detail });
  }
  log(`${results[results.length - 1]?.status ?? '?'} ${name}`);
}

async function getJson<T>(path: string): Promise<T> {
  const response = await fetch(path);
  if (!response.ok) {
    throw new Error(`GET ${path} failed with ${String(response.status)}`);
  }
  return (await response.json()) as T;
}

function vectorsFrom(file: VectorFile): V1Vectors {
  const bytes = (name: string): Uint8Array => fromHexString(file.files[name] ?? '');
  const encode = (text: string): Uint8Array => new TextEncoder().encode(text);
  return {
    password: encode(file.password),
    message: encode(file.message),
    context: encode(file.context),
    mlKem768: {
      keystore: bytes('ml-kem-768.sqk'),
      ciphertext: bytes('ml-kem-768.ciphertext'),
      sharedSecret: bytes('ml-kem-768.shared-secret'),
    },
    mlDsa65: {
      keystore: bytes('ml-dsa-65.sqk'),
      publicKey: bytes('ml-dsa-65.public'),
      signature: bytes('ml-dsa-65.signature'),
    },
  };
}

async function importGlue(query = ''): Promise<WasmGlue> {
  // The module path is absolute and served by the runner; it is not known to the type checker.
  const specifier = `/wasm/solqrypt_wasm.js${query}`;
  return (await import(/* @vite-ignore */ specifier)) as WasmGlue;
}

async function main(): Promise<void> {
  let interopOut: InteropBundle | undefined;
  const wasmUrl = new URL('/wasm/solqrypt_wasm_bg.wasm', location.href);

  const vectorFile = await getJson<VectorFile>('/vectors.json');
  const foreign = await getJson<InteropBundle>('/interop/native.json');

  const glue = await importGlue();
  // Passing a URL makes the glue fetch and compile the module: the real browser path.
  const backend = await loadWasmBackend({ glue, wasm: wasmUrl });
  const context = { backend, expectedRuntime: 'wasm' as const, vectors: vectorsFrom(vectorFile) };

  for (const testCase of conformanceCases) {
    await record(`conformance: ${testCase.name}`, () => testCase.run(context));
  }

  await record(
    'rejects bytes that are not a WebAssembly module with RUNTIME_UNAVAILABLE',
    async () => {
      const fresh = await importGlue(`?instance=${String(Date.now())}`);
      try {
        await loadWasmBackend({ glue: fresh, wasm: new Uint8Array([1, 2, 3, 4]) });
      } catch (error) {
        const code = (error as { code?: string }).code;
        if (code !== 'RUNTIME_UNAVAILABLE') {
          throw new Error(`unexpected error code ${code ?? 'none'}`, { cause: error });
        }
        return;
      }
      throw new Error('invalid module bytes were accepted');
    },
  );

  await record('interop: Chrome WebAssembly consumes the Node.js native bundle', () =>
    consumeBundle(backend, foreign),
  );
  await record('interop: Chrome WebAssembly produces a bundle', async () => {
    interopOut = await produceBundle(backend);
  });

  const report = {
    userAgent: navigator.userAgent,
    secureContext: window.isSecureContext,
    crossOriginIsolated: window.crossOriginIsolated,
    wasmVersion: glue.wasmVersion(),
    results,
    interopOut,
  };
  await fetch('/report', { method: 'POST', body: JSON.stringify(report) });
}

window.addEventListener('error', (event) => {
  void fetch('/page-error', { method: 'POST', body: event.message });
});

main().catch(async (error: unknown) => {
  const message = error instanceof Error ? error.message : 'non-Error thrown';
  log(`FATAL ${message}`);
  await fetch('/report', {
    method: 'POST',
    body: JSON.stringify({ fatal: message, results }),
  });
});
