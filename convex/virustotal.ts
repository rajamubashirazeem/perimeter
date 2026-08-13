import { v } from 'convex/values';
import { action, internalMutation, query } from './_generated/server';
import { internal } from './_generated/api';

// VT_API_KEY lives in Convex's server-side environment store, set with:
//   npx convex env set VT_API_KEY <your key>
// It is never sent to the browser and never appears in client bundle code.
const VT_BASE = 'https://www.virustotal.com/api/v3';

function vtHeaders() {
  const key = process.env.VT_API_KEY;
  if (!key) {
    throw new Error(
      'VT_API_KEY is not set on this Convex deployment. Run: npx convex env set VT_API_KEY <your key>'
    );
  }
  return { 'x-apikey': key, 'Content-Type': 'application/x-www-form-urlencoded' };
}

function extractVendors(results = {}) {
  return Object.entries(results).map(([name, data]) => ({
    name,
    category: data.category,
    result: data.result ?? undefined,
  }));
}

function sumStats(stats = {}) {
  return Object.values(stats).reduce((a, b) => a + (b || 0), 0);
}

const vendorValidator = v.object({
  name: v.string(),
  category: v.string(),
  result: v.optional(v.string()),
});

// Step 1 of a URL scan: submit the URL, get back an analysis id to poll.
export const submitUrlScan = action({
  args: { url: v.string() },
  handler: async (_ctx, { url }) => {
    const res = await fetch(`${VT_BASE}/urls`, {
      method: 'POST',
      headers: vtHeaders(),
      body: new URLSearchParams({ url }),
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data?.error?.message || 'VirusTotal rejected the request');
    }
    return { analysisId: data.data.id };
  },
});

// Step 2: poll the analysis until VirusTotal finishes, then persist + return it.
export const pollAnalysis = action({
  args: { analysisId: v.string(), target: v.string() },
  handler: async (ctx, { analysisId, target }) => {
    const res = await fetch(`${VT_BASE}/analyses/${analysisId}`, { headers: vtHeaders() });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data?.error?.message || 'Lookup failed');
    }

    const attrs = data.data.attributes;
    if (attrs.status !== 'completed') {
      return { status: attrs.status };
    }

    const stats = attrs.stats ?? {};
    const resolvedTarget = data.meta?.url_info?.url ?? target;
    const vendors = extractVendors(attrs.results);
    const total = sumStats(stats);

    const result = {
      status: 'completed',
      target: resolvedTarget,
      malicious: stats.malicious ?? 0,
      suspicious: stats.suspicious ?? 0,
      harmless: stats.harmless ?? 0,
      undetected: stats.undetected ?? 0,
      total,
      vendors,
    };

    await ctx.runMutation(internal.virustotal.recordScan, { kind: 'url', ...result });
    return result;
  },
});

// Hash lookups are synchronous - VirusTotal either has a report or it doesn't.
export const scanHash = action({
  args: { hash: v.string() },
  handler: async (ctx, { hash }) => {
    const res = await fetch(`${VT_BASE}/files/${encodeURIComponent(hash)}`, {
      headers: vtHeaders(),
    });
    const data = await res.json();
    if (!res.ok) {
      const msg =
        res.status === 404 ? 'No report found for that hash' : data?.error?.message || 'Lookup failed';
      throw new Error(msg);
    }

    const attrs = data.data.attributes;
    const stats = attrs.last_analysis_stats ?? {};
    const vendors = extractVendors(attrs.last_analysis_results);
    const total = sumStats(stats);

    const result = {
      status: 'completed',
      target: attrs.meaningful_name || hash,
      malicious: stats.malicious ?? 0,
      suspicious: stats.suspicious ?? 0,
      harmless: stats.harmless ?? 0,
      undetected: stats.undetected ?? 0,
      total,
      vendors,
    };

    await ctx.runMutation(internal.virustotal.recordScan, { kind: 'hash', ...result });
    return result;
  },
});

export const recordScan = internalMutation({
  args: {
    target: v.string(),
    kind: v.union(v.literal('url'), v.literal('hash')),
    malicious: v.number(),
    suspicious: v.number(),
    harmless: v.number(),
    undetected: v.number(),
    total: v.number(),
    vendors: v.array(vendorValidator),
    status: v.optional(v.string()),
  },
  handler: async (ctx, args) => {
    const { status, ...record } = args;
    await ctx.db.insert('scans', record);
  },
});

// Reactive: every connected browser gets this feed live, no polling needed.
export const recentScans = query({
  args: {},
  handler: async (ctx) => {
    return await ctx.db.query('scans').order('desc').take(8);
  },
});
