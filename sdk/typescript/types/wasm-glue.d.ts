/**
 * Declarations of the `@solqrypt/sdk/wasm/glue` subpath: the JavaScript glue that
 * `wasm-bindgen --target web` generates for the WebAssembly module.
 *
 * The declarations that `wasm-bindgen` generates reference DOM types
 * (`WebAssembly`, `BufferSource`, `RequestInfo`), so they are not shipped. This file
 * describes the same functions with the DOM-free types of `@solqrypt/sdk/wasm`, and the
 * module namespace is assignable to `WasmGlue`.
 *
 * The glue also exports the classes behind the returned handles. They are internal and
 * deliberately not declared.
 */

import type { WasmGlue } from '../dist/wasm.js';

/** Asynchronous initialiser: fetches and compiles the module. */
declare const initialise: WasmGlue['default'];
export default initialise;

/** Synchronous initialiser for an already available module or bytes. */
export declare const initSync: WasmGlue['initSync'];
export declare const wasmVersion: WasmGlue['wasmVersion'];

export declare const capabilities: WasmGlue['capabilities'];
export declare const selfTest: WasmGlue['selfTest'];
export declare const generateKeyPair: WasmGlue['generateKeyPair'];
export declare const verify: WasmGlue['verify'];
export declare const encapsulate: WasmGlue['encapsulate'];
export declare const openPrivateKey: WasmGlue['openPrivateKey'];
export declare const peekKeystoreAlgorithm: WasmGlue['peekKeystoreAlgorithm'];
