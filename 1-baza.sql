-- =====================================================================
--  NAFS LOYIHASI — Telegram Mini App bazasi (Supabase)
--  Supabase → SQL Editor → shu faylni to'liq qo'yib, RUN bosing.
--  Hech narsani o'zgartirmang. Bot tokeni va parol ilovaning o'zida kiritiladi.
-- =====================================================================

create extension if not exists pgcrypto with schema extensions;

-- ---------- Jadvallar ----------
create table if not exists settings (
  id          int primary key default 1 check (id = 1),
  title       text not null default 'Nafs loyihasi',
  start_date  date not null default (now() at time zone 'Asia/Tashkent')::date,
  days_total  int  not null default 30 check (days_total between 1 and 365),
  questions   jsonb not null default '[
    "Bugun nafsim meni nimaga undadi?",
    "Qaysi holatda unga qarshi tura oldim?",
    "Qaysi holatda yengildim va bunga nima sabab bo''ldi?",
    "Ertaga nimani boshqacha qilaman?"
  ]'::jsonb
);

create table if not exists secrets (
  id          int primary key default 1 check (id = 1),
  bot_token   text not null,
  admin_code  text not null
);

create table if not exists members (
  tg_id       bigint primary key,
  full_name   text not null,
  username    text default '',
  role        text not null default 'student' check (role in ('student','admin')),
  status      text not null default 'pending' check (status in ('pending','approved','removed')),
  created_at  timestamptz not null default now()
);

create table if not exists tasks (
  day    int primary key check (day between 1 and 365),
  title  text not null,
  body   text not null default '',
  link   text not null default ''
);

create table if not exists completions (
  tg_id    bigint references members(tg_id) on delete cascade,
  day      int not null,
  note     text not null default '',
  reply    text not null default '',
  done_at  timestamptz not null default now(),
  primary key (tg_id, day)
);

create table if not exists muhosaba (
  tg_id       bigint references members(tg_id) on delete cascade,
  day         int not null,
  answers     jsonb not null default '[]'::jsonb,
  rating      int check (rating between 1 and 5),
  reply       text not null default '',
  updated_at  timestamptz not null default now(),
  primary key (tg_id, day)
);

create table if not exists lessons (
  id          bigint generated always as identity primary key,
  title       text not null,
  body        text not null default '',
  link        text not null default '',
  sort        int  not null default 0,
  created_at  timestamptz not null default now()
);

create table if not exists lesson_views (
  tg_id      bigint references members(tg_id) on delete cascade,
  lesson_id  bigint references lessons(id) on delete cascade,
  viewed_at  timestamptz not null default now(),
  primary key (tg_id, lesson_id)
);

-- Hech kim jadvallarni to'g'ridan-to'g'ri o'qiy olmaydi — faqat pastdagi funksiyalar orqali.
alter table settings     enable row level security;
alter table secrets      enable row level security;
alter table members      enable row level security;
alter table tasks        enable row level security;
alter table completions  enable row level security;
alter table muhosaba     enable row level security;
alter table lessons      enable row level security;
alter table lesson_views enable row level security;

insert into settings (id) values (1) on conflict do nothing;

-- ---------- Yordamchi funksiyalar ----------
create or replace function _urldecode(s text) returns text
language plpgsql immutable as $$
declare
  bin bytea := ''::bytea;
  i int := 1;
  n int := length(s);
  c text;
begin
  while i <= n loop
    c := substr(s, i, 1);
    if c = '%' and i + 2 <= n then
      bin := bin || decode(substr(s, i + 1, 2), 'hex');
      i := i + 3;
    elsif c = '+' then
      bin := bin || '\x20'::bytea;
      i := i + 1;
    else
      bin := bin || convert_to(c, 'UTF8');
      i := i + 1;
    end if;
  end loop;
  return convert_from(bin, 'UTF8');
end $$;

-- Telegram initData imzosini tekshiradi va foydalanuvchini qaytaradi
create or replace function _tg_user(init_data text) returns jsonb
language plpgsql stable security definer set search_path = public, extensions as $$
declare
  p text; k text; v text; h text;
  kv text[] := '{}'; kv2 text[] := '{}';
  token text; secret bytea; dcs text; dcs2 text;
  u jsonb; auth_date bigint;
begin
  if init_data is null or init_data = '' then raise exception 'NO_INIT_DATA'; end if;
  select bot_token into token from secrets where id = 1;
  if token is null then raise exception 'NO_TOKEN'; end if;

  foreach p in array string_to_array(init_data, '&') loop
    k := split_part(p, '=', 1);
    v := _urldecode(substr(p, length(k) + 2));
    if k = 'hash' then
      h := v;
    else
      kv := kv || (k || '=' || v);
      if k <> 'signature' then kv2 := kv2 || (k || '=' || v); end if;
      if k = 'user' then u := v::jsonb; end if;
      if k = 'auth_date' then auth_date := v::bigint; end if;
    end if;
  end loop;

  select string_agg(x, E'\n' order by x collate "C") into dcs  from unnest(kv)  x;
  select string_agg(x, E'\n' order by x collate "C") into dcs2 from unnest(kv2) x;
  secret := hmac(convert_to(token, 'UTF8'), convert_to('WebAppData', 'UTF8'), 'sha256');

  if h is null or (
       encode(hmac(convert_to(dcs,  'UTF8'), secret, 'sha256'), 'hex') <> h
   and encode(hmac(convert_to(coalesce(dcs2, ''), 'UTF8'), secret, 'sha256'), 'hex') <> h) then
    raise exception 'BAD_INIT_DATA';
  end if;
  if auth_date is null or extract(epoch from now()) - auth_date > 172800 then
    raise exception 'EXPIRED';
  end if;
  if u is null or u->>'id' is null then raise exception 'BAD_INIT_DATA'; end if;
  return u;
end $$;

create or replace function _raw_day() returns int
language sql stable security definer set search_path = public as $$
  select ((now() at time zone 'Asia/Tashkent')::date - start_date) + 1 from settings where id = 1
$$;

create or replace function _current_day() returns int
language sql stable security definer set search_path = public as $$
  select greatest(0, least(s.days_total, _raw_day())) from settings s where id = 1
$$;

create or replace function _member(init_data text) returns members
language plpgsql stable security definer set search_path = public as $$
declare u jsonb; m members;
begin
  u := _tg_user(init_data);
  select * into m from members where tg_id = (u->>'id')::bigint;
  return m;
end $$;

create or replace function _approved(init_data text) returns members
language plpgsql stable security definer set search_path = public as $$
declare m members;
begin
  m := _member(init_data);
  if m.tg_id is null then raise exception 'NOT_MEMBER'; end if;
  if m.status <> 'approved' then raise exception 'NOT_APPROVED'; end if;
  return m;
end $$;

create or replace function _admin(init_data text) returns members
language plpgsql stable security definer set search_path = public as $$
declare m members;
begin
  m := _member(init_data);
  if m.tg_id is null or m.role <> 'admin' then raise exception 'NOT_ADMIN'; end if;
  return m;
end $$;

create or replace function _settings_json() returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object('title', title, 'start_date', start_date, 'days_total', days_total, 'questions', questions)
  from settings where id = 1
$$;

-- ---------- Tolibalar uchun ----------
create or replace function get_state(init_data text) returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare u jsonb; m members; cd int; res jsonb;
begin
  u := _tg_user(init_data);
  select * into m from members where tg_id = (u->>'id')::bigint;
  cd := _current_day();
  res := jsonb_build_object(
    'tg_user', u,
    'me', case when m.tg_id is null then null else
          jsonb_build_object('tg_id', m.tg_id, 'full_name', m.full_name, 'role', m.role, 'status', m.status) end,
    'settings', _settings_json(),
    'current_day', cd,
    'raw_day', _raw_day());
  if m.tg_id is null or m.status <> 'approved' then return res; end if;

  return res || jsonb_build_object(
    'tasks', coalesce((select jsonb_agg(to_jsonb(t) order by t.day) from tasks t where t.day <= cd), '[]'),
    'completions', coalesce((select jsonb_agg(jsonb_build_object('day', c.day, 'note', c.note, 'reply', c.reply, 'done_at', c.done_at) order by c.day)
                             from completions c where c.tg_id = m.tg_id), '[]'),
    'muhosaba', coalesce((select jsonb_agg(jsonb_build_object('day', x.day, 'answers', x.answers, 'rating', x.rating, 'reply', x.reply, 'updated_at', x.updated_at) order by x.day)
                          from muhosaba x where x.tg_id = m.tg_id), '[]'),
    'lessons', coalesce((select jsonb_agg(to_jsonb(l) order by l.sort, l.id) from lessons l), '[]'),
    'views', coalesce((select jsonb_agg(v.lesson_id) from lesson_views v where v.tg_id = m.tg_id), '[]'),
    'board', coalesce((
      select jsonb_agg(jsonb_build_object('name', b.full_name, 'points', b.points, 'days_done', b.days_done, 'is_me', b.tg_id = m.tg_id)
                       order by b.points desc, b.full_name)
      from (
        select mm.tg_id, mm.full_name,
          (select count(*) from completions c where c.tg_id = mm.tg_id) as days_done,
          (select count(*) from completions c where c.tg_id = mm.tg_id) * 10
          + (select count(*) from muhosaba x where x.tg_id = mm.tg_id) * 5
          + (select count(*) from lesson_views v where v.tg_id = mm.tg_id) * 5 as points
        from members mm where mm.status = 'approved' and mm.role = 'student'
      ) b), '[]'));
end $$;

create or replace function register(init_data text, p_name text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare u jsonb;
begin
  u := _tg_user(init_data);
  if coalesce(trim(p_name), '') = '' then raise exception 'NO_NAME'; end if;
  insert into members (tg_id, full_name, username)
  values ((u->>'id')::bigint, left(trim(p_name), 80), coalesce(u->>'username', ''))
  on conflict (tg_id) do update set full_name = excluded.full_name
    where members.status = 'pending';
  return get_state(init_data);
end $$;

create or replace function admin_login(init_data text, p_code text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare u jsonb; code text; nm text;
begin
  u := _tg_user(init_data);
  select admin_code into code from secrets where id = 1;
  if p_code is distinct from code then raise exception 'BAD_CODE'; end if;
  nm := trim(coalesce(u->>'first_name', '') || ' ' || coalesce(u->>'last_name', ''));
  insert into members (tg_id, full_name, username, role, status)
  values ((u->>'id')::bigint, coalesce(nullif(nm, ''), 'Ustoz'), coalesce(u->>'username', ''), 'admin', 'approved')
  on conflict (tg_id) do update set role = 'admin', status = 'approved';
  return get_state(init_data);
end $$;

create or replace function complete_task(init_data text, p_day int, p_note text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare m members;
begin
  m := _approved(init_data);
  if p_day < 1 or p_day > _current_day() then raise exception 'DAY_LOCKED'; end if;
  if not exists (select 1 from tasks where day = p_day) then raise exception 'NO_TASK'; end if;
  insert into completions (tg_id, day, note) values (m.tg_id, p_day, left(coalesce(p_note, ''), 4000))
  on conflict (tg_id, day) do update set note = excluded.note;
  return get_state(init_data);
end $$;

create or replace function save_muhosaba(init_data text, p_day int, p_answers jsonb, p_rating int) returns jsonb
language plpgsql security definer set search_path = public as $$
declare m members;
begin
  m := _approved(init_data);
  if p_day < 1 or p_day > _current_day() then raise exception 'DAY_LOCKED'; end if;
  if jsonb_typeof(p_answers) <> 'array' then raise exception 'BAD_DATA'; end if;
  insert into muhosaba (tg_id, day, answers, rating, updated_at)
  values (m.tg_id, p_day, p_answers, p_rating, now())
  on conflict (tg_id, day) do update set answers = excluded.answers, rating = excluded.rating, updated_at = now();
  return get_state(init_data);
end $$;

create or replace function mark_lesson(init_data text, p_lesson bigint) returns jsonb
language plpgsql security definer set search_path = public as $$
declare m members;
begin
  m := _approved(init_data);
  insert into lesson_views (tg_id, lesson_id) values (m.tg_id, p_lesson) on conflict do nothing;
  return get_state(init_data);
end $$;

-- ---------- Ustoz uchun ----------
create or replace function admin_state(init_data text) returns jsonb
language plpgsql stable security definer set search_path = public as $$
begin
  perform _admin(init_data);
  return jsonb_build_object(
    'settings', _settings_json(),
    'current_day', _current_day(),
    'raw_day', _raw_day(),
    'members', coalesce((select jsonb_agg(to_jsonb(m) order by m.created_at) from members m), '[]'),
    'tasks', coalesce((select jsonb_agg(to_jsonb(t) order by t.day) from tasks t), '[]'),
    'lessons', coalesce((select jsonb_agg(to_jsonb(l) order by l.sort, l.id) from lessons l), '[]'),
    'completions', coalesce((select jsonb_agg(to_jsonb(c) order by c.day) from completions c), '[]'),
    'muhosaba', coalesce((select jsonb_agg(to_jsonb(x) order by x.day) from muhosaba x), '[]'),
    'views', coalesce((select jsonb_agg(to_jsonb(v)) from lesson_views v), '[]'));
end $$;

create or replace function admin_member(init_data text, p_tg_id bigint, p_status text) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  perform _admin(init_data);
  if p_status not in ('pending','approved','removed') then raise exception 'BAD_DATA'; end if;
  update members set status = p_status where tg_id = p_tg_id and role = 'student';
  return admin_state(init_data);
end $$;

create or replace function admin_save_task(init_data text, p_day int, p_title text, p_body text, p_link text) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  perform _admin(init_data);
  if coalesce(trim(p_title), '') = '' then raise exception 'NO_TITLE'; end if;
  insert into tasks (day, title, body, link) values (p_day, trim(p_title), coalesce(p_body, ''), coalesce(trim(p_link), ''))
  on conflict (day) do update set title = excluded.title, body = excluded.body, link = excluded.link;
  return admin_state(init_data);
end $$;

create or replace function admin_delete_task(init_data text, p_day int) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  perform _admin(init_data);
  delete from tasks where day = p_day;
  return admin_state(init_data);
end $$;

create or replace function admin_save_lesson(init_data text, p_id bigint, p_title text, p_body text, p_link text, p_sort int) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  perform _admin(init_data);
  if coalesce(trim(p_title), '') = '' then raise exception 'NO_TITLE'; end if;
  if p_id is null then
    insert into lessons (title, body, link, sort) values (trim(p_title), coalesce(p_body, ''), coalesce(trim(p_link), ''), coalesce(p_sort, 0));
  else
    update lessons set title = trim(p_title), body = coalesce(p_body, ''), link = coalesce(trim(p_link), ''), sort = coalesce(p_sort, 0) where id = p_id;
  end if;
  return admin_state(init_data);
end $$;

create or replace function admin_delete_lesson(init_data text, p_id bigint) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  perform _admin(init_data);
  delete from lessons where id = p_id;
  return admin_state(init_data);
end $$;

create or replace function admin_save_settings(init_data text, p_title text, p_start date, p_days int, p_questions jsonb) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  perform _admin(init_data);
  if jsonb_typeof(p_questions) <> 'array' then raise exception 'BAD_DATA'; end if;
  update settings set title = coalesce(nullif(trim(p_title), ''), title), start_date = coalesce(p_start, start_date),
    days_total = coalesce(p_days, days_total), questions = p_questions where id = 1;
  return admin_state(init_data);
end $$;

create or replace function admin_reply(init_data text, p_kind text, p_tg_id bigint, p_day int, p_reply text) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  perform _admin(init_data);
  if p_kind = 'task' then
    update completions set reply = coalesce(p_reply, '') where tg_id = p_tg_id and day = p_day;
  elsif p_kind = 'muhosaba' then
    update muhosaba set reply = coalesce(p_reply, '') where tg_id = p_tg_id and day = p_day;
  else
    raise exception 'BAD_DATA';
  end if;
  return admin_state(init_data);
end $$;


-- ---------- 30 kunlik vazifalar (oldindan kiritilgan; ilovada o'zgartirsa bo'ladi) ----------
insert into tasks (day, title, body) values (1, $q$Nafsim bilan tanishuv$q$, $q$"Albatta, nafs yomonlikka ko'p buyuruvchidir" (Yusuf, 53).

Dushmanni yengish uchun avval uni tanish kerak. Bugun nafsingizni faqat kuzatasiz, kurashmaysiz.

Vazifa:
1. Kun davomida 5 marta to'xtab, o'zingizdan so'rang: "Hozir nafsim nima istayapti?"
2. Har safar javobni yozib boring: telefon, shirinlik, uxlash, gapirish, kimnidir tanqid qilish...
3. Kechqurun ro'yxatga qarang: qaysi istak eng ko'p takrorlandi?

Izohga shu eng ko'p takrorlangan istakni yozing.$q$) on conflict (day) do nothing;
insert into tasks (day, title, body) values (2, $q$Nafsimning bahonalari$q$, $q$Nafs hech qachon "gunoh qil" demaydi. U "keyin qilasan", "bir martaga hech narsa qilmaydi", "sen charchading-ku" deydi.

Vazifa:
1. Bugun nafsingiz sizga aytgan 3 ta bahonani so'zma-so'z yozib oling.
2. Har birining qarshisiga aql va Qur'on nomidan javob yozing.
   Masalan: "Keyin o'qiyman" → "Keyin bo'lishiga kafolatim yo'q."
3. Ertaga shu bahona yana kelsa, tayyor javobingizni ichingizda ayting.

Ko'rasiz: nafsning ovozini tanigan odamni u osonlikcha aldolmaydi.$q$) on conflict (day) do nothing;
insert into tasks (day, title, body) values (3, $q$Tetik ovchisi$q$, $q$Miya har bir odatni 4 halqali zanjir qilib saqlaydi:
SIGNAL → ISTAK → AMAL → MUKOFOT

Masalan: zerikdim (signal) → yangilik kerak (istak) → telefonni ochdim (amal) → bir lahza rohat (mukofot).

Vazifa:
Bitta yomon odatingizni oling va zanjirini yozing:
• Qachon boshlanadi? (vaqt, joy, kim bilan)
• Undan oldin qanday his bo'ladi? (charchoq, zerikish, xafagarchilik)
• Aslida nimani qidiryapsiz? (dam, e'tibor, tasalli)

Signalni topgan odam zanjirni o'zi xohlagan joyda uza oladi.$q$) on conflict (day) do nothing;
insert into tasks (day, title, body) values (4, $q$Juftlik kuni: ko'zgu$q$, $q$"Mo'min mo'minning ko'zgusidir" (Abu Dovud).

Nafs o'z aybini ko'rmaydi, boshqaning aybini esa darrov topadi. Bugun ko'zgudan foydalanamiz.

Vazifa:
1. Juftingizga muloyimlik bilan ayting: "Menda ko'rgan bitta illatimni ayt, xafa bo'lmayman."
2. Faqat tinglang. Oqlanmang, tushuntirmang, kulib o'tib ketmang.
3. "Jazakillahu xoyron" deng.
4. Keyin rollarni almashing.

Izohga gap qanday tuyulganini va eshitganingizda nafsingiz nima qilmoqchi bo'lganini yozing.$q$) on conflict (day) do nothing;
insert into tasks (day, title, body) values (5, $q$Telefon ro'zasi$q$, $q$Telefonning har bir bildirishnomasi miyaga ozgina dopamin beradi. Miya shu "tez rohat"ga o'rganib qolgani uchun bir joyda jim o'tirolmay qoladi.

Vazifa:
• Bugun ketma-ket 3 soat telefonga umuman tegmang (masalan, asrdan shomgacha).
• Telefonni boshqa xonaga qo'ying.
• Shu vaqtni ota-ona, farzand, kitob yoki zikr bilan to'ldiring.

Izohga yozing: qaysi daqiqada qo'lingiz eng ko'p telefonga talpindi? O'sha paytda nafsingiz sizga nima dedi?$q$) on conflict (day) do nothing;
insert into tasks (day, title, body) values (6, $q$Uch marta "yo'q"$q$, $q$"Kim Robbining maqomidan qo'rqsa va nafsini havoyi istaklardan qaytarsa, albatta, jannat uning joyidir" (Nozi'at, 40–41).

Katta g'alabalar kichik "yo'q"lardan boshlanadi. Iroda ham mashq qilingan sari kuchayib boradi.

Vazifa:
Bugun nafsingizning 3 ta kichik istagiga ataylab "yo'q" deng:
• kerak bo'lmagan shirinlik
• "yana 5 daqiqa" uxlash
• bekor aylantirilayotgan lenta
• yoki o'zingiz tanlagan boshqa narsa

Har bir "yo'q" dan keyin ichingizda "Alhamdulillah" deng. Izohga uchta g'alabangizni yozing.$q$) on conflict (day) do nothing;
insert into tasks (day, title, body) values (7, $q$1-hafta yakuni: asosiy illatim$q$, $q$"Ey iymon keltirganlar! Allohdan qo'rqinglar. Har bir jon ertaga uchun nima taqdim qilganiga qarasin" (Hashr, 18).

Hazrati Umar (r.a.) aytganlar: "Hisob-kitob qilinishingizdan oldin o'zingizni hisob-kitob qiling."

Vazifa:
1. 1–6-kun izohlaringizni qayta o'qing.
2. Eng ko'p takrorlangan va sizni eng ko'p yengayotgan BITTA illatni tanlang.
3. Unga nom bering (masalan: "Dangasa", "Jahldor", "Telefonchi").
4. Bu oyning qolgan qismida asosiy jangingiz shu illat bilan bo'ladi.

Izohga illatingiz nomini va nega aynan uni tanlaganingizni yozing.$q$) on conflict (day) do nothing;
insert into tasks (day, title, body) values (8, $q$Til ro'zasi$q$, $q$"Kim Allohga va oxirat kuniga iymon keltirsa, yaxshi gapirsin yoki jim tursin" (Buxoriy, Muslim).

Bugun tilingiz ro'za tutadi: g'iybat, shikoyat, masxara, bekor gap yo'q.

Vazifa:
• Bitta qog'ozni yoningizda olib yuring.
• Tilingiz "ro'zani buzsa", qog'ozga chiziq tortib, bir marta istig'for ayting.
• Gapirishdan oldin o'zingizdan so'rang: "Bu gap rostmi? Kerakmi? Yaxshimi?"

Kechqurun chiziqlarni sanang va sonini izohga yozing. Bu yerda uyalish yo'q, faqat halollik bor.$q$) on conflict (day) do nothing;
insert into tasks (day, title, body) values (9, $q$Shikoyatsiz kun$q$, $q$Odam miyasi yomon narsani yaxshi narsadan tezroq payqab, uzoqroq eslab qoladi. Shikoyat shu yomon tomonni yanada kattalashtiradi.

Vazifa:
• 24 soat hech narsadan shikoyat qilmang: ob-havo, charchoq, bolalar, narx-navo, odamlar.
• Shikoyat qilgingiz kelsa, gapni "Alhamdulillah, ..." bilan boshlang va davomini o'zgartiring.
  Masalan: "Charchadim" o'rniga "Alhamdulillah, bugun ko'p ish qildim."
• Beixtiyor shikoyat qilib qo'ysangiz, xafa bo'lmang, shunchaki qaytadan boshlang.

Izohga yozing: kun oxirida qalbingiz qanday bo'ldi?$q$) on conflict (day) do nothing;
insert into tasks (day, title, body) values (10, $q$G'azab xaritasi$q$, $q$"Kuchli odam kurashda yenguvchi emas. Kuchli odam g'azab paytida o'zini tuta oluvchidir" (Buxoriy, Muslim).

Vazifa — bugun g'azabingizni o'rganasiz:
1. Sizni nima jahlingizni chiqardi? Kim, qayerda, nima sababdan?
2. G'azab tanangizning qayerida bilindi? Yuzingiz qizardimi, yuragingiz urib ketdimi, qo'lingiz qaltiradimi?
3. Jahl kelganda sunnatni sinab ko'ring: "A'uzu billahi minash-shaytonir rojiym" deng. Tik turgan bo'lsangiz o'tiring, so'ng jim turing.

G'azab to'lqini qisqa: bir necha daqiqa sukut qilsangiz, u pasaya boshlaydi. Izohga xaritangizni yozing.$q$) on conflict (day) do nothing;
insert into tasks (day, title, body) values (11, $q$Ko'z hifzi$q$, $q$Ko'z qalbning darvozasidir. Ko'rgan narsamiz qalbga havas, hasad yoki norozilik bo'lib tushadi (Nur, 30–31).

Vazifa:
1. Ijtimoiy tarmoqlarda sizda hasad, norozilik yoki "mening hayotim yomon" degan fikr uyg'otadigan 3 ta sahifani toping.
2. Ularni o'chiring yoki ovozini o'chirib qo'ying (mute).
3. Bugun boshqalarning hayotini ko'rib o'tirish o'rniga 10 daqiqa Qur'on yoki foydali kitob o'qing.

Izohga yozing: sahifalarni o'chirish qiyin bo'ldimi? Nega?$q$) on conflict (day) do nothing;
insert into tasks (day, title, body) values (12, $q$Hasadni duoga aylantirish$q$, $q$Rasululloh (s.a.v.) aytdilar: musulmon birodari uchun uning yo'qligida duo qilsa, boshida turgan farishta "Omin, senga ham shunday bo'lsin" deydi (Muslim).

Hasad — nafsning eng yashirin kasalliklaridan biri. Bugun uni "o'g'irlab", duoga aylantiramiz.

Vazifa:
• Kimgadir havasingiz yoki hasadingiz kelsa, darhol uning uchun yashirincha duo qiling: "Allohim, unga bergan ne'matingni ziyoda qil."
• Bu odam kim bo'lsa ham: dugona, qarindosh, blogger...
• Necha marta duo qilganingizni sanang.

Ajablanarlisi shuki, siz unga tilagan har bir yaxshilikni farishta sizga ham tilaydi.$q$) on conflict (day) do nothing;
insert into tasks (day, title, body) values (13, $q$Juftlik kuni: sukut suhbati$q$, $q$Nafs doim birinchi bo'lishni, gapni bo'lishni, o'zini isbotlashni istaydi. Bugun uni sukut bilan tarbiyalaymiz.

Vazifa:
1. Juftingiz bilan qo'ng'iroqda yoki yuzma-yuz uchrashing.
2. U 10 daqiqa o'zini nima bezovta qilayotgani haqida gapiradi. Siz faqat tinglaysiz: gapini bo'lmaysiz, maslahat bermaysiz, o'zingiz haqingizda gapirmaysiz.
3. Oxirida faqat bitta jumla aytasiz: "Seni eshitdim."
4. Keyin rollarni almashasiz.

Izohga yozing: jim turish qanchalik qiyin bo'ldi?$q$) on conflict (day) do nothing;
insert into tasks (day, title, body) values (14, $q$2-hafta yakuni: jang hisoboti$q$, $q$Ikki hafta o'tdi. Endi asosiy illatingiz bilan bo'lgan jangni sarhisob qilamiz.

Vazifa:
1. Bu hafta illatingiz sizni taxminan necha marta yengdi? Siz uni necha marta yengdingiz?
2. O'zingizga 1 dan 10 gacha baho bering.
3. Eng qiyin lahza qaysi bo'ldi? O'shanda qanday his qildingiz?
4. Eng katta g'alabangiz qaysi bo'ldi?
5. Kelasi hafta uchun bitta aniq reja yozing.

Eslatma: nafs bilan kurash bir kunda tugamaydi. Yiqilib, yana turish ham g'alabadir.$q$) on conflict (day) do nothing;
insert into tasks (day, title, body) values (15, $q$Yashirin amal$q$, $q$"Amallar faqat niyatlarga bog'liqdir" (Buxoriy, Muslim).

Riyo nafsga "seni ko'rishsin, maqtashsin" deb pichirlaydi. Bugun nafsga hech kim ko'rmaydigan amal qildiramiz.

Vazifa:
• Bugun bitta yaxshi amalni shunday qilingki, buni Allohdan boshqa hech kim bilmasin: sadaqa, duo, yordam, nafl namoz...
• Uni hech kimga aytmang: na oilangizga, na juftingizga.
• Hatto bu yerdagi izohda ham NIMA qilganingizni yozmang.

Izohga faqat amal paytida va undan keyin qalbingizda nimani his qilganingizni yozing.$q$) on conflict (day) do nothing;
insert into tasks (day, title, body) values (16, $q$Kamtarlik mashqi$q$, $q$Kibr — nafsning "men"i. Uning davosi esa kamtarlikdir.

Bugungi 3 ta vazifa:
1. Kim bilan uchrashsangiz, unga birinchi bo'lib salom bering. Yoshi kichiklarga ham.
2. Uydagi hech kim qilgisi kelmaydigan ishni o'zingiz, so'ralmasdan bajaring.
3. Biror xatoingiz bo'lsa, bahona qilmasdan "Kechirasiz, men xato qildim" deng.

Izohga yozing: qaysi biri nafsingizga eng og'ir botdi?$q$) on conflict (day) do nothing;
insert into tasks (day, title, body) values (17, $q$Maqtovsiz kun$q$, $q$Bugun nafsni "ko'rsatish"dan ro'za tutdiramiz.

Vazifa:
• O'zingizni, bolangizni, qilgan ishingizni maqtamang.
• Yutuqlaringiz haqida gapirmang.
• Status, rasm yoki post qo'ymang.
• Sizni kimdir maqtasa, ichingizda "Alhamdulillah, bu Allohdan" deng.

Kun davomida kuzating: nafsingiz kimgadir nimanidir ko'rsatishni yoki aytishni necha marta xohladi? Izohga shu holatlarni yozing.$q$) on conflict (day) do nothing;
insert into tasks (day, title, body) values (18, $q$Yettita narsa$q$, $q$Dunyo muhabbati qalbni og'irlashtiradi. Ba'zan qalbimiz biz ishlatmaydigan buyumlarga ham bog'lanib qolgan bo'ladi.

Vazifa:
1. Uyingizdan uzoq vaqtdan beri ishlatilmayotgan 7 ta narsani toping: kiyim, idish, kitob, buyum.
2. Ularni muhtojga sadaqa qiling yoki hadya qiling.
3. Ichida bittasi siz uchun "qimmat", ajralishga qiyin narsa bo'lsin.

Izohga yozing: qaysi buyumdan ajralish eng qiyin bo'ldi va nega? Nafsingiz o'shanda nima dedi?$q$) on conflict (day) do nothing;
insert into tasks (day, title, body) values (19, $q$Ongli dasturxon$q$, $q$Qorin nafsi ham shoshilishni yaxshi ko'radi. Odam ovqatni ko'pincha tamini ham sezmasdan, telefonga qarab yeydi.

Bugun dasturxonda sunnat adablarini qilasiz:
• "Bismillah" bilan boshlang.
• O'tirib, o'ng qo'l bilan yeng.
• Ovqat paytida telefonga qaramang.
• Sekin yeng: har luqmaning ta'mini his qiling va bu ne'matni kim yetkazganini o'ylang (yer, dehqon, onangiz...).
• "Alhamdulillah" bilan tugating.

Izohga yozing: ongli ovqatlanish oddiy ovqatlanishdan nimasi bilan farq qildi?$q$) on conflict (day) do nothing;
insert into tasks (day, title, body) values (20, $q$Juftlik kuni: kechirish$q$, $q$"Kechirsinlar va o'tib yuborsinlar. Alloh sizlarni mag'firat qilishini yaxshi ko'rmaysizmi?!" (Nur, 22).

Nafs xafagarchilikni yillab saqlaydi, chunki u "men haqman" demoqchi.

Vazifa:
1. Ichingizda xafagarchilik saqlab yurgan bir kishini eslang.
2. Unga kechirim xati yozing. Xatni yuborish shart emas, bu xat — o'zingiz uchun.
3. Xat oxirida yozing: "Allohim, men uni kechirdim, Sen ham meni kechir."
4. Juftingiz bilan gaplashing: kechirishning eng qiyin joyi nima bo'ldi? Xatni o'qib berish shart emas.

Izohga yozing: xatdan keyin yengillik his qildingizmi?$q$) on conflict (day) do nothing;
insert into tasks (day, title, body) values (21, $q$3-hafta yakuni: men o'zgaryapmanmi?$q$, $q$Uch hafta o'tdi. Endi orqaga qaraymiz.

Vazifa:
1. 1-kun va 7-kun izohlaringizni qayta o'qing.
2. O'sha paytdagi o'zingiz bilan bugungi o'zingizni solishtiring:
   • nimalar o'zgardi?
   • nimalar hali o'zgarmadi?
3. Asosiy illatingizga yana 1 dan 10 gacha baho bering. 14-kundagi baho bilan solishtiring.

Tadqiqotlarga ko'ra, yangi odat o'rnashishi uchun o'rtacha 2 oyga yaqin vaqt kerak. Siz hozir yo'lning o'rtasidasiz, to'xtamang.$q$) on conflict (day) do nothing;
insert into tasks (day, title, body) values (22, $q$O'ttizta ne'mat$q$, $q$"Agar shukr qilsangiz, albatta, sizga ziyoda qilurman" (Ibrohim, 7).

Illatdan tozalangan qalbni yaxshi narsa bilan to'ldirish kerak, aks holda bo'sh joyni nafs yana egallaydi. Birinchi to'ldiruvchi — shukr.

Vazifa:
Bugun 30 ta ne'matni sanab yozing. Faqat katta ne'matlar emas, mayda narsalar ham bo'lsin: issiq choy, ko'rayotgan ko'zingiz, kimningdir tabassumi...

Yozib bo'lgach, ro'yxatni ovoz chiqarib o'qing va har biriga "Alhamdulillah" deng.$q$) on conflict (day) do nothing;
insert into tasks (day, title, body) values (23, $q$Shoshilmagan zikr$q$, $q$"Ogoh bo'lingizkim, Allohni zikr qilish bilan qalblar orom topur" (Ra'd, 28).

Nafs zikrni ham shoshiltiradi, "tezroq tugat" deydi.

Vazifa:
• Bugun har namozdan keyin tasbehni (33 marta "Subhanalloh", 33 marta "Alhamdulillah", 34 marta "Allohu akbar") shoshilmasdan ayting.
• Har bir so'zning ma'nosini o'ylab ayting.
• Juda sekin bo'lsa ham, oxirigacha diqqatingizni saqlashga harakat qiling.

Izohga yozing: qaysi namozdan keyingi zikr eng xotirjam o'tdi? Fikringiz qayerlarga qochib ketdi?$q$) on conflict (day) do nothing;
insert into tasks (day, title, body) values (24, $q$Lazzatlarni buzuvchini eslash$q$, $q$"Lazzatlarni buzuvchi — o'limni ko'p eslanglar" (Termiziy).

O'limni eslash qo'rqitish uchun emas. U nafsning "hali vaqt ko'p" degan aldovini buzadi va hayotni qadrlashni o'rgatadi.

Vazifa:
Tinch joyda o'tirib, uchta savolga javob yozing:
1. Agar umrimdan bir oy qolgan bo'lsa, nimani darhol to'xtatgan bo'lardim?
2. Kimdan kechirim so'ragan, kimga mehrimni aytgan bo'lardim?
3. Qaysi ishni "keyinga" qoldirmagan bo'lardim?

So'ng shulardan bittasini bugunoq bajaring.$q$) on conflict (day) do nothing;
insert into tasks (day, title, body) values (25, $q$Xizmat kuni$q$, $q$Nafs faqat o'zini o'ylaydi. Qalb esa boshqalarga xizmat qilganda kengayadi.

Vazifa:
Bugun 3 kishiga hech narsa kutmasdan xizmat qiling:
1. Ota-onangiz yoki qaynota-qaynonangizdan biriga. Masalan, choy damlab bering, oyog'ini uqalang, uzoq suhbatlashing.
2. Oilangizdan biriga. U sizdan kutmagan yordamni qiling.
3. Begona yoki uzoq odamga. Qo'shni, kasal tanish yoki yolg'iz insonga.

Izohga yozing: xizmat qilgandan keyin qalbingizda qanday his bo'ldi?$q$) on conflict (day) do nothing;
insert into tasks (day, title, body) values (26, $q$Juftlik kuni: rag'bat xati$q$, $q$Uch haftadan beri juftingiz bilan bir-biringizning ko'zgusi bo'ldingiz. Bugun ko'zguning go'zal tomonini ko'rsatasiz.

Vazifa:
1. Juftingizga xat yozib yuboring. Unda:
   • shu oyda unda ko'rgan 3 ta o'zgarishni,
   • uning eng kuchli fazilatini,
   • unga bo'lgan duongizni yozing.
2. Xat samimiy va aniq bo'lsin. "Sen zo'rsan" emas, "o'tgan hafta ... qilganingni ko'rdim" deb yozing.

Izohga yozing: sizga kelgan xatni o'qiganda nimani his qildingiz?$q$) on conflict (day) do nothing;
insert into tasks (day, title, body) values (27, $q$Sahar g'alabasi$q$, $q$Nafs uyquni eng ko'p sevadi. Sahar vaqti esa duolar ijobat bo'ladigan, rahmat yog'iladigan vaqtdir.

Vazifa:
1. Bugun (yoki ertaga tongda) bomdoddan 20–30 daqiqa oldin turing.
2. Tahorat qilib, ikki rakat nafl namoz o'qing.
3. Kamida 70 marta istig'for ayting.
4. Shu oydagi kurashingiz uchun Allohdan yordam so'rang.

Izohga yozing: turishda nafsingiz sizga qanday bahonalar aytdi va siz uni qanday yengdingiz?$q$) on conflict (day) do nothing;
insert into tasks (day, title, body) values (28, $q$Yangi odat rejasi$q$, $q$Illatni shunchaki tashlab bo'lmaydi: uning o'rniga yaxshi odat qo'yish kerak. Aks holda bo'shagan joyni nafs yana egallaydi.

3-kundagi zanjiringizni (signal → istak → amal → mukofot) eslang.

Vazifa:
1. Signal va mukofot qoladi, faqat AMALni almashtirasiz.
2. Rejangizni "Agar ..., men ..." shaklida yozing:
   "Agar zerikib, qo'lim telefonga cho'zilsa, men tahorat qilib 2 bet Qur'on o'qiyman."
   "Agar jahlim chiqsa, men o'tirib 10 marta istig'for aytaman."
3. Shunday 3 ta reja yozing va ularni ko'zingiz tushadigan joyga yopishtiring.

Izohga rejalaringizni yozing.$q$) on conflict (day) do nothing;
insert into tasks (day, title, body) values (29, $q$Bir yildan keyingi o'zimga xat$q$, $q$Bu oy siz nafsingiz haqida ko'p narsani bildingiz. Endi bu ilmni yo'qotmaslik kerak.

Vazifa:
Bir yildan keyin o'qiydigan o'zingizga xat yozing:
• Bu oy nafsim haqida nimani bildim?
• Qaysi kun eng qiyin bo'ldi, qaysi kun eng go'zal?
• Qaysi odatimni nima bo'lsa ham saqlab qolishim kerak?
• Bir yildan keyin qanday inson bo'lishni xohlayman?

Xatni konvertga solib, ustiga bir yildan keyingi sanani yozing va yashirib qo'ying.$q$) on conflict (day) do nothing;
insert into tasks (day, title, body) values (30, $q$Yakuniy muhosaba va ahd$q$, $q$"Uni poklagan kishi najot topdi. Uni kirlagan kishi esa nomurod bo'ldi" (Shams, 9–10).
"Ey xotirjam nafs! Robbingga U sendan rozi, sen Undan rozi holda qayt!" (Fajr, 27–28).

Alhamdulillah, 30 kunlik yo'lni bosib o'tdingiz.

Yakuniy vazifa:
1. Asosiy illatingizga oxirgi marta 1 dan 10 gacha baho bering. 7-, 14- va 21-kundagi baholar bilan solishtiring.
2. Bu oyda o'zingizda ko'rgan 3 ta o'zgarishni yozing.
3. Hali ustida ishlash kerak bo'lgan 1 ta narsani yozing.
4. O'zingizga ahd yozing: "Men, ..., Alloh roziligi uchun nafsim ustida ishlashni davom ettirishga ahd qilaman."

Bu izohni ustozingiz alohida o'qiydi.$q$) on conflict (day) do nothing;


-- ---------- Birinchi sozlash (ilova ichidan) ----------
create or replace function needs_setup() returns boolean
language sql stable security definer set search_path = public as $$
  select not exists (select 1 from members where role = 'admin')
$$;

create or replace function setup(init_data text, p_token text, p_code text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare u jsonb; nm text;
begin
  if not needs_setup() then raise exception 'ALREADY_SETUP'; end if;
  if coalesce(trim(p_token), '') = '' or coalesce(trim(p_code), '') = '' then raise exception 'BAD_DATA'; end if;
  insert into secrets (id, bot_token, admin_code) values (1, trim(p_token), trim(p_code))
  on conflict (id) do update set bot_token = excluded.bot_token, admin_code = excluded.admin_code;
  u := _tg_user(init_data);  -- token noto'g'ri bo'lsa, hammasi bekor qilinadi
  nm := trim(coalesce(u->>'first_name', '') || ' ' || coalesce(u->>'last_name', ''));
  insert into members (tg_id, full_name, username, role, status)
  values ((u->>'id')::bigint, coalesce(nullif(nm, ''), 'Ustoz'), coalesce(u->>'username', ''), 'admin', 'approved')
  on conflict (tg_id) do update set role = 'admin', status = 'approved';
  return get_state(init_data);
end $$;

-- ---------- Ruxsatlar ----------
revoke all on all tables in schema public from anon, authenticated;
revoke execute on all functions in schema public from public, anon, authenticated;
grant execute on function
  needs_setup(), setup(text, text, text),
  get_state(text), register(text, text), admin_login(text, text),
  complete_task(text, int, text), save_muhosaba(text, int, jsonb, int), mark_lesson(text, bigint),
  admin_state(text), admin_member(text, bigint, text), admin_save_task(text, int, text, text, text),
  admin_delete_task(text, int), admin_save_lesson(text, bigint, text, text, text, int),
  admin_delete_lesson(text, bigint), admin_save_settings(text, text, date, int, jsonb),
  admin_reply(text, text, bigint, int, text)
to anon, authenticated;
