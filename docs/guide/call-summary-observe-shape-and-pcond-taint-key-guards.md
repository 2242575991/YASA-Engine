# `CallSummaryLayeredStore` `observeShape` Insertion & Key Hashing Guards

## Overview

This guide documents fixes in `call-summary/store.ts` and `call-summary/keys.ts`:

1. **L2/L3 Slot Materialization (`store.ts`)**:
   - `observeShape` now inserts `shapeKey.key` into the newly created `l2` map when `targetKey.key` is seen for the first time, and `observeRisk` initializes missing `l2`/`l3` maps instead of dropping `riskKey` silently.
2. **Null-Safe `pcond`, Consistent `isTainted`, & UTF-8 Byte Estimation (`keys.ts`)**:
   - `buildCallSummaryPcondHash` safely handles nullish elements in `pcond` arrays.
   - `isTaintedValue` checks `isTainted` alongside `isTaintedRec` so taint bitmasks match `readBooleanTaintFlag`.
   - `estimateRawKeyBytes` and `buildLayerKey` measure UTF-8 byte lengths via `Buffer.byteLength`.
