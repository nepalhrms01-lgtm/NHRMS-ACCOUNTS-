-- NHRM Amounts — registers with team access control
-- Run in Supabase Dashboard → SQL Editor → New query → Run.
-- Safe to re-run: it upgrades the earlier schema and keeps settings you changed.
--
-- Access model:
--   Admin (superadmin/editor) — full access + manage teammates
--   Member                    — view and add records only; cannot edit or delete
--   Pending                   — signed up, waiting for an admin to approve
--   Disabled                  — no access to the registers
-- Admins choose per person which modules (amounts / sales) they can view and add.
-- nepalhrms01@gmail.com becomes superadmin; nhrms@account.com becomes member.
-- Never put the service_role / secret key in the browser.

-- ---------------------------------------------------------------------------
-- Tables
-- ---------------------------------------------------------------------------

create table if not exists public.yushuu_amounts (
  id text primary key,
  company text not null,
  amount numeric(14,2) not null check (amount >= 0),
  owner text not null,
  month text not null check (month ~ '^[0-9]{4}-[0-9]{2}$'),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.yushuu_sales (
  id text primary key,
  month text not null,
  party text not null,
  invoice text not null default '',
  invoice_date date,
  vat_no text not null default '',
  base numeric(14,2) not null default 0 check (base >= 0),
  vat numeric(14,2) not null default 0 check (vat >= 0),
  total numeric(14,2) not null default 0 check (total >= 0),
  payment text not null default 'Other',
  status text not null default 'completed' check (status in ('completed', 'cancelled')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.yushuu_profiles (
  user_id uuid primary key references auth.users (id) on delete cascade,
  email text not null default '',
  role text not null default 'member',
  created_at timestamptz not null default now()
);

-- Permission columns (added in v4).
alter table public.yushuu_profiles add column if not exists status text;
alter table public.yushuu_profiles add column if not exists can_view_amounts boolean;
alter table public.yushuu_profiles add column if not exists can_add_amounts boolean;
alter table public.yushuu_profiles add column if not exists can_view_sales boolean;
alter table public.yushuu_profiles add column if not exists can_add_sales boolean;

-- Fill values only where they are still empty, so re-running never resets
-- permissions that an admin changed in the app.
update public.yushuu_profiles set
  status = coalesce(status, case when role = 'disabled' then 'disabled' else 'active' end),
  can_view_amounts = coalesce(can_view_amounts, true),
  can_add_amounts = coalesce(can_add_amounts, role in ('superadmin', 'editor', 'member')),
  can_view_sales = coalesce(can_view_sales, true),
  can_add_sales = coalesce(can_add_sales, role in ('superadmin', 'editor', 'member', 'sales'));

alter table public.yushuu_profiles alter column status set default 'pending';
alter table public.yushuu_profiles alter column status set not null;
alter table public.yushuu_profiles alter column can_view_amounts set default true;
alter table public.yushuu_profiles alter column can_view_amounts set not null;
alter table public.yushuu_profiles alter column can_add_amounts set default true;
alter table public.yushuu_profiles alter column can_add_amounts set not null;
alter table public.yushuu_profiles alter column can_view_sales set default true;
alter table public.yushuu_profiles alter column can_view_sales set not null;
alter table public.yushuu_profiles alter column can_add_sales set default true;
alter table public.yushuu_profiles alter column can_add_sales set not null;

alter table public.yushuu_profiles drop constraint if exists yushuu_profiles_status_check;
alter table public.yushuu_profiles add constraint yushuu_profiles_status_check
  check (status in ('active', 'pending', 'disabled'));

alter table public.yushuu_profiles drop constraint if exists yushuu_profiles_role_check;
alter table public.yushuu_profiles add constraint yushuu_profiles_role_check
  check (role in ('superadmin', 'editor', 'member', 'sales', 'viewer', 'disabled'));
alter table public.yushuu_profiles alter column role set default 'member';

-- v5: amounts keep invoice/VAT details; each amount is mirrored into sales (same id).
alter table public.yushuu_amounts add column if not exists invoice text not null default '';
alter table public.yushuu_amounts add column if not exists invoice_date date;
alter table public.yushuu_amounts add column if not exists nepali_month text not null default '';
alter table public.yushuu_amounts add column if not exists vat_no text not null default '';
alter table public.yushuu_amounts add column if not exists base numeric(14,2) not null default 0;
alter table public.yushuu_amounts add column if not exists vat numeric(14,2) not null default 0;
alter table public.yushuu_amounts add column if not exists payment text not null default 'Other';
alter table public.yushuu_amounts add column if not exists status text not null default 'completed';
alter table public.yushuu_sales add column if not exists owner text not null default '';

-- v6: leads pipeline permissions
alter table public.yushuu_profiles add column if not exists can_view_leads boolean;
alter table public.yushuu_profiles add column if not exists can_add_leads boolean;
update public.yushuu_profiles set
  can_view_leads = coalesce(can_view_leads, true),
  can_add_leads = coalesce(can_add_leads, role in ('superadmin', 'editor', 'member', 'sales'));
alter table public.yushuu_profiles alter column can_view_leads set default true;
alter table public.yushuu_profiles alter column can_view_leads set not null;
alter table public.yushuu_profiles alter column can_add_leads set default true;
alter table public.yushuu_profiles alter column can_add_leads set not null;

create index if not exists yushuu_amounts_month_idx on public.yushuu_amounts (month);
create index if not exists yushuu_sales_month_idx on public.yushuu_sales (month);

create or replace function public.yushuu_set_updated_at()
returns trigger
language plpgsql
as $$
begin
  new.updated_at = now();
  return new;
end;
$$;

drop trigger if exists yushuu_amounts_updated_at on public.yushuu_amounts;
create trigger yushuu_amounts_updated_at
  before update on public.yushuu_amounts
  for each row execute function public.yushuu_set_updated_at();

drop trigger if exists yushuu_sales_updated_at on public.yushuu_sales;
create trigger yushuu_sales_updated_at
  before update on public.yushuu_sales
  for each row execute function public.yushuu_set_updated_at();

-- ---------------------------------------------------------------------------
-- Roles and permissions
-- ---------------------------------------------------------------------------

-- Only these two logins are admins by default; everyone else is a member.
create or replace function public.yushuu_default_role(user_email text)
returns text
language sql
immutable
as $$
  select case lower(coalesce(user_email, ''))
    when 'nepalhrms01@gmail.com' then 'superadmin'
    else 'member'
  end
$$;

-- Reads the caller's role without triggering profile RLS recursion.
create or replace function public.yushuu_role()
returns text
language sql
stable
security definer
set search_path = public
as $$
  select role from public.yushuu_profiles where user_id = auth.uid()
$$;

create or replace function public.yushuu_is_admin()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select coalesce((
    select role in ('superadmin', 'editor') and status = 'active'
    from public.yushuu_profiles
    where user_id = auth.uid()
  ), false)
$$;

-- module is 'amounts' or 'sales'.
create or replace function public.yushuu_can_view(module text)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select coalesce((
    select status = 'active' and (
      role in ('superadmin', 'editor')
      or case when module = 'amounts' then (can_view_amounts or can_add_amounts) when module = 'sales' then (can_view_sales or can_add_sales) else (can_view_leads or can_add_leads) end
    )
    from public.yushuu_profiles
    where user_id = auth.uid()
  ), false)
$$;

create or replace function public.yushuu_can_add(module text)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select coalesce((
    select status = 'active' and (
      role in ('superadmin', 'editor')
      or case when module = 'amounts' then can_add_amounts when module = 'sales' then can_add_sales else can_add_leads end
    )
    from public.yushuu_profiles
    where user_id = auth.uid()
  ), false)
$$;

-- Every new auth user gets a profile row: admins active, everyone else pending.
create or replace function public.yushuu_handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_role text := public.yushuu_default_role(new.email);
begin
  insert into public.yushuu_profiles (user_id, email, role, status)
  values (
    new.id,
    coalesce(new.email, ''),
    v_role,
    case when v_role = 'superadmin' then 'active' else 'pending' end
  )
  on conflict (user_id) do nothing;
  return new;
end;
$$;

drop trigger if exists yushuu_on_auth_user_created on auth.users;
create trigger yushuu_on_auth_user_created
  after insert on auth.users
  for each row execute function public.yushuu_handle_new_user();

-- Backfill existing users as active so nobody is locked out by the upgrade.
insert into public.yushuu_profiles (user_id, email, role, status)
select
  u.id,
  coalesce(u.email, ''),
  public.yushuu_default_role(u.email),
  'active'
from auth.users u
on conflict (user_id) do nothing;

-- ---------------------------------------------------------------------------
-- Row level security
-- ---------------------------------------------------------------------------

alter table public.yushuu_amounts enable row level security;
alter table public.yushuu_sales enable row level security;
alter table public.yushuu_profiles enable row level security;

revoke all on public.yushuu_amounts from anon;
revoke all on public.yushuu_sales from anon;
revoke all on public.yushuu_profiles from anon;

grant select, insert, update, delete on public.yushuu_amounts to authenticated;
grant select, insert, update, delete on public.yushuu_sales to authenticated;
grant select, insert, update on public.yushuu_profiles to authenticated;

-- Amounts: view/add by permission, edit/delete admin only.
drop policy if exists "yushuu amounts read" on public.yushuu_amounts;
create policy "yushuu amounts read"
  on public.yushuu_amounts for select
  to authenticated
  using (public.yushuu_can_view('amounts'));

drop policy if exists "yushuu amounts insert" on public.yushuu_amounts;
create policy "yushuu amounts insert"
  on public.yushuu_amounts for insert
  to authenticated
  with check (public.yushuu_can_add('amounts'));

drop policy if exists "yushuu amounts update" on public.yushuu_amounts;
create policy "yushuu amounts update"
  on public.yushuu_amounts for update
  to authenticated
  using (public.yushuu_is_admin())
  with check (public.yushuu_is_admin());

drop policy if exists "yushuu amounts delete" on public.yushuu_amounts;
create policy "yushuu amounts delete"
  on public.yushuu_amounts for delete
  to authenticated
  using (public.yushuu_is_admin());

-- Sales: view/add by permission, edit/delete admin only.
drop policy if exists "yushuu sales read" on public.yushuu_sales;
create policy "yushuu sales read"
  on public.yushuu_sales for select
  to authenticated
  using (public.yushuu_can_view('sales'));

drop policy if exists "yushuu sales insert" on public.yushuu_sales;
create policy "yushuu sales insert"
  on public.yushuu_sales for insert
  to authenticated
  with check (public.yushuu_can_add('sales'));

drop policy if exists "yushuu sales update" on public.yushuu_sales;
create policy "yushuu sales update"
  on public.yushuu_sales for update
  to authenticated
  using (public.yushuu_is_admin())
  with check (public.yushuu_is_admin());

drop policy if exists "yushuu sales delete" on public.yushuu_sales;
create policy "yushuu sales delete"
  on public.yushuu_sales for delete
  to authenticated
  using (public.yushuu_is_admin());

-- Profiles: read your own row (admins read all); only admins add or change.
drop policy if exists "yushuu profiles read" on public.yushuu_profiles;
create policy "yushuu profiles read"
  on public.yushuu_profiles for select
  to authenticated
  using (user_id = auth.uid() or public.yushuu_is_admin());

drop policy if exists "yushuu profiles insert" on public.yushuu_profiles;
create policy "yushuu profiles insert"
  on public.yushuu_profiles for insert
  to authenticated
  with check (public.yushuu_is_admin());

drop policy if exists "yushuu profiles update" on public.yushuu_profiles;
create policy "yushuu profiles update"
  on public.yushuu_profiles for update
  to authenticated
  using (public.yushuu_is_admin())
  with check (public.yushuu_is_admin());

-- ---------------------------------------------------------------------------
-- ---------------------------------------------------------------------------
-- v6: Leads pipeline (inbound client inquiries and who owns each one)
-- ---------------------------------------------------------------------------
create table if not exists public.yushuu_leads (
  id text primary key,
  client_name text not null,
  company text not null default '',
  employee_size text not null default '',
  first_call_remarks text not null default '',
  remarks text not null default '',
  owner text not null default '',
  status text not null default 'new' check (status in ('new', 'calling', 'won', 'lost')),
  lead_date date,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

drop trigger if exists yushuu_leads_updated_at on public.yushuu_leads;
create trigger yushuu_leads_updated_at
  before update on public.yushuu_leads
  for each row execute function public.yushuu_set_updated_at();

alter table public.yushuu_leads enable row level security;
revoke all on public.yushuu_leads from anon;
grant select, insert, update, delete on public.yushuu_leads to authenticated;

drop policy if exists "yushuu leads read" on public.yushuu_leads;
create policy "yushuu leads read"
  on public.yushuu_leads for select to authenticated
  using (public.yushuu_can_view('leads'));

drop policy if exists "yushuu leads insert" on public.yushuu_leads;
create policy "yushuu leads insert"
  on public.yushuu_leads for insert to authenticated
  with check (public.yushuu_can_add('leads'));

-- Anyone who can add leads can take over or change a lead (owner/status).
drop policy if exists "yushuu leads update" on public.yushuu_leads;
create policy "yushuu leads update"
  on public.yushuu_leads for update to authenticated
  using (public.yushuu_can_add('leads'))
  with check (public.yushuu_can_add('leads'));

drop policy if exists "yushuu leads delete" on public.yushuu_leads;
create policy "yushuu leads delete"
  on public.yushuu_leads for delete to authenticated
  using (public.yushuu_is_admin());

-- Notes
-- 1. Teammates cannot edit or delete records — only view and add, and only in
--    the modules an admin allows. Admins keep full access.
-- 2. New sign-ups start as Pending; an admin approves them in the Team panel.
-- 3. Supabase → Authentication → Providers → Email: keep "Confirm email" on,
--    or teammates must click the confirmation link before they can sign in.
-- 4. In the Team panel, "Add teammate" creates the login; if email delivery is
--    not set up, confirm the user in Authentication → Users manually.
-- ---------------------------------------------------------------------------
