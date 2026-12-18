# 0002: Go och SQLite för socd

Datum: 2026-12-18 · Status: accepterad (Claes valde Go 2026-12-18)

## Bakgrund
socd ska ta emot loggar, lagra dem, köra regler och skicka larm inom ca 1 GB RAM, och vara lätt att driftsätta i en LXC.

## Beslut
- **Go**: en statisk binär utan runtime att installera, lågt minnesbehov och bra stöd för nätverk och samtidighet.
- **SQLite** (WAL + FTS5), en databasfil per dag: ingen separat databasserver, fritextsök ingår och retention blir att ta bort gamla filer.

## Alternativ
- Python: snabbare att börja med, men högre minnesbehov och krångligare driftsättning.
- Rust: lika snålt, men långsammare att utveckla i.
- DuckDB eller ClickHouse: bättre för analys, men tyngre (ClickHouse) eller sämre på många små skrivningar (DuckDB).

## Konsekvenser
Om datamängden växer långt över förväntan kan vi byta lagringslagret bakom ett gränssnitt i `internal/store`.
