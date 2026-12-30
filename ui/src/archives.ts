import { createSignal } from 'solid-js';
import { apiFetch } from './api';

/** A folder with stored logs that a group writes to. */
export interface Archive {
  group: string;
  source: string;
  region: string;
  endpoint: string;
  allow_http: boolean;
}

/** The folders the person signed in may read. */
export const [archives, setArchives] = createSignal<Archive[]>([]);

export async function loadArchives(): Promise<Archive[]> {
  try {
    const res = await apiFetch<{ archives: Archive[] }>('/api/v1/archives');
    setArchives(res.archives);
  } catch {
    setArchives([]);
  }
  return archives();
}

export const findArchive = (source: string) => archives().find((a) => a.source === source);
