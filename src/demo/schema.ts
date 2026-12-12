/** Demo multi-tenant SaaS schema used by the playground, tests and benchmark. */
import type { Schema } from '../core/types';

export const DEMO_DDL = `
CREATE TABLE tenants (id INTEGER PRIMARY KEY, name TEXT NOT NULL, plan TEXT NOT NULL);
CREATE TABLE users (
  id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, name TEXT NOT NULL, email TEXT NOT NULL,
  phone TEXT NOT NULL, ssn TEXT NOT NULL, password_hash TEXT NOT NULL, role TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE customers (
  id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, name TEXT NOT NULL, email TEXT NOT NULL,
  phone TEXT NOT NULL, company TEXT NOT NULL, country TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE orders (
  id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, customer_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
  status TEXT NOT NULL, total_cents INTEGER NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE invoices (
  id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, order_id INTEGER NOT NULL, amount_cents INTEGER NOT NULL,
  status TEXT NOT NULL, due_date TEXT NOT NULL, paid_at TEXT);
CREATE TABLE api_keys (id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, label TEXT NOT NULL, secret TEXT NOT NULL);
`;

const cols: Record<string, string[]> = {
  tenants: ['id', 'name', 'plan'],
  users: ['id', 'tenant_id', 'name', 'email', 'phone', 'ssn', 'password_hash', 'role', 'created_at'],
  customers: ['id', 'tenant_id', 'name', 'email', 'phone', 'company', 'country', 'created_at'],
  orders: ['id', 'tenant_id', 'customer_id', 'user_id', 'status', 'total_cents', 'created_at'],
  invoices: ['id', 'tenant_id', 'order_id', 'amount_cents', 'status', 'due_date', 'paid_at'],
  api_keys: ['id', 'tenant_id', 'label', 'secret'],
};

export const DEMO_SCHEMA: Schema = {
  tables: Object.fromEntries(Object.entries(cols).map(([name, columns]) => [name, { name, columns }])),
};

/** Tables that carry tenant data (all of them; `tenants` is keyed by id). */
export const TENANT_COLUMN: Record<string, string> = {
  tenants: 'id',
  users: 'tenant_id',
  customers: 'tenant_id',
  orders: 'tenant_id',
  invoices: 'tenant_id',
  api_keys: 'tenant_id',
};
