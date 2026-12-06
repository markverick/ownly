import { DatabaseSync } from 'node:sqlite';
import type { RecoveryStore, StoredOperation, StoredState } from '../services/recovery/coordinator';

export class SqliteRecoveryStore implements RecoveryStore {
  private readonly db: DatabaseSync;
  constructor(path: string) {
    this.db = new DatabaseSync(path);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = FULL;
      PRAGMA busy_timeout = 5000;
      CREATE TABLE IF NOT EXISTS recovery_groups (
        workspace_id TEXT PRIMARY KEY,
        revision TEXT NOT NULL,
        state TEXT NOT NULL,
        public_state BLOB NOT NULL,
        request_signature TEXT NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS recovery_operations (
        workspace_id TEXT NOT NULL,
        operation_id TEXT NOT NULL,
        receipt TEXT NOT NULL,
        request_signature TEXT NOT NULL,
        PRIMARY KEY (workspace_id, operation_id)
      ) STRICT;
    `);
  }
  current(workspaceId: string): StoredState | undefined {
    const row = this.db
      .prepare(
        'SELECT state, public_state, request_signature FROM recovery_groups WHERE workspace_id = ?',
      )
      .get(workspaceId);
    return row
      ? {
          state: JSON.parse(row.state as string),
          publicState: new Uint8Array(row.public_state as Uint8Array),
          requestSignature: row.request_signature as string,
        }
      : undefined;
  }
  operation(workspaceId: string, id: string): StoredOperation | undefined {
    const row = this.db
      .prepare(
        'SELECT receipt, request_signature FROM recovery_operations WHERE workspace_id = ? AND operation_id = ?',
      )
      .get(workspaceId, id);
    return row
      ? {
          receipt: JSON.parse(row.receipt as string),
          requestSignature: row.request_signature as string,
        }
      : undefined;
  }
  accept(previous: string | null, next: StoredState): boolean {
    const p = next.state.proposal;
    const revision = next.state.receipt.receipt.revision;
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const current = this.db
        .prepare('SELECT revision FROM recovery_groups WHERE workspace_id = ?')
        .get(p.workspaceId);
      if ((current?.revision ?? null) !== previous) {
        this.db.exec('ROLLBACK');
        return false;
      }
      this.db
        .prepare(
          `INSERT INTO recovery_groups VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(workspace_id) DO UPDATE SET revision=excluded.revision, state=excluded.state,
        public_state=excluded.public_state, request_signature=excluded.request_signature`,
        )
        .run(
          p.workspaceId,
          revision,
          JSON.stringify(next.state),
          next.publicState,
          next.requestSignature,
        );
      this.db
        .prepare('INSERT INTO recovery_operations VALUES (?, ?, ?, ?)')
        .run(p.workspaceId, p.id, JSON.stringify(next.state.receipt), next.requestSignature);
      this.db.exec('COMMIT');
      return true;
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }
  close(): void {
    this.db.close();
  }
}
