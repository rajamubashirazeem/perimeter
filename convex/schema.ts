import { defineSchema, defineTable } from 'convex/server';
import { v } from 'convex/values';

export default defineSchema({
  scans: defineTable({
    target: v.string(),
    kind: v.union(v.literal('url'), v.literal('hash')),
    malicious: v.number(),
    suspicious: v.number(),
    harmless: v.number(),
    undetected: v.number(),
    total: v.number(),
    vendors: v.array(
      v.object({
        name: v.string(),
        category: v.string(),
        result: v.optional(v.string()),
      })
    ),
  }),
});
