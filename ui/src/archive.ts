/** Where the full copy goes: a kind of storage, and a bucket or folder in it */
export const STORES = [
  { id: 's3', name: 'Amazon S3', start: 's3://', example: 'company-logs/hallow' },
  { id: 'r2', name: 'S3 compatible', start: 's3://', example: 'company-logs/hallow' },
  { id: 'gs', name: 'Google Cloud Storage', start: 'gs://', example: 'company-logs/hallow' },
  { id: 'az', name: 'Azure Blob Storage', start: 'az://', example: 'logs/hallow' },
  { id: 'file', name: 'A folder on the machine', start: 'file://', example: '/var/lib/hallow/archive' },
] as const;

export type StoreId = (typeof STORES)[number]['id'];

/** Dollars for a gigabyte a month, as the providers list it for the first terabytes. */
export const PRICES: Partial<Record<StoreId, number>> = { s3: 0.023, gs: 0.02, az: 0.018 };

export function placeIn(destination: string, endpoint: string): { store: StoreId; path: string } {
  const store =
    STORES.find((s) => destination.startsWith(s.start) && (s.id !== 's3' || !endpoint)) ??
    STORES[STORES.length - 1];
  return { store: store.id, path: destination.replace(/^[a-z0-9]+:\/\//, '') };
}

export const addressIn = (store: StoreId, path: string): string => {
  const { start } = STORES.find((s) => s.id === store) ?? STORES[0];
  const typed = path.trim().replace(/^[a-z0-9]+:\/\//, '');
  return start + (store === 'file' ? typed.replace(/^\/*/, '/') : typed.replace(/^\/+/, ''));
};

/** Dollars a month to keep so much a day for a year, once a year is full */
export const yearCost = (bytesADay: number, store: StoreId): number | undefined => {
  const price = PRICES[store];
  return price === undefined ? undefined : (bytesADay / 1e9) * 365 * price;
};
