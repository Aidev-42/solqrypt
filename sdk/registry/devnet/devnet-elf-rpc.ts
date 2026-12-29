/**
 * Test-only RPC view for the isolated local acceptance of the actual Devnet build (mode
 * `rehearsal-devnet-elf`, F11).
 *
 * The Devnet build binds the Devnet network id into every message it verifies, so exercising it
 * needs a client created for `devnet`. The client refuses any endpoint whose genesis is not
 * Devnet. This view presents the Devnet genesis hash to the client for a LOCAL validator only;
 * every other call goes to the real RPC unchanged. Guards, each checked before the view exists:
 *
 *  - the endpoint is loopback (127.0.0.1, localhost or ::1);
 *  - the validator's real genesis is not Devnet, Mainnet or testnet (complete 32-byte compare);
 *  - the caller verifies the program at the given ID is the pinned Devnet build.
 *
 * The client, its network checks and the Devnet tools are unchanged; no production path builds
 * this view (it is created only by `acceptance-devnet.ts --rehearsal-devnet-elf`).
 */
import {
  assertGenesis,
  DEVNET_GENESIS_HASH,
  RegistryError,
  type RegistryRpc,
} from '@solqrypt/registry';

function isLoopback(url: string): boolean {
  let host: string;
  try {
    host = new URL(url).hostname.replace(/^\[|\]$/g, '');
  } catch {
    return false;
  }
  return host === '127.0.0.1' || host === 'localhost' || host === '::1';
}

export interface DevnetElfView {
  readonly rpc: RegistryRpc;
  /** The validator's real genesis hash (recorded in the evidence). */
  readonly realGenesis: string;
}

export async function devnetElfView(url: string, rpc: RegistryRpc): Promise<DevnetElfView> {
  if (!isLoopback(url)) {
    throw new RegistryError(
      'UNSUPPORTED_CLUSTER',
      'the Devnet-ELF rehearsal view is limited to a loopback validator',
    );
  }
  const realGenesis = await rpc.getGenesisHash();
  // Refuses Mainnet, testnet and Devnet: the view never fronts a public cluster.
  assertGenesis(realGenesis, 'localnet');
  const view = new Proxy(rpc, {
    get(target, property, receiver) {
      if (property === 'getGenesisHash') {
        return () => Promise.resolve(DEVNET_GENESIS_HASH);
      }
      const value: unknown = Reflect.get(target, property, receiver);
      return typeof value === 'function'
        ? (value as (...a: unknown[]) => unknown).bind(target)
        : value;
    },
  });
  return { rpc: view, realGenesis };
}
