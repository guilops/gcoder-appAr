# Ar no Preço Certo

Aplicativo web / PWA para geração de orçamentos de climatização por voz ou manual, com PDF profissional, envio direto no WhatsApp, modo demonstração 100% mockado, fluxo automatizado de ativação via Pix (R$ 19,90 promoção por preço limitado — Acesso Vitalício), painel administrativo e trava de sessão única.

## Opção 1 — 100% Estático no GitHub Pages com Supabase (Recomendado para GitHub Pages)

Não precisa de servidor Node.js nem Vercel: a API inteira roda via **RPC seguro (`SECURITY DEFINER` + RLS bloqueando acesso direto às tabelas)** dentro do próprio Supabase.

1. Crie um projeto gratuito no [Supabase](https://supabase.com).
2. No painel do Supabase, abra **SQL Editor → New Query**, cole todo o conteúdo de [supabase-setup.sql](supabase-setup.sql) e clique em **Run**.
3. Vá em **Project Settings → API** (ou **Connect / API Keys**) e copie:
   - **Project URL** (`https://seu-projeto.supabase.co`)
   - **anon public key**
4. Cole essas duas informações no arquivo [supabase-config.js](supabase-config.js).
5. Suba no GitHub e ative o **GitHub Pages** na branch `main`.
6. Na primeira abertura do site, na aba **Conta Full**, aparecerá **"1º Acesso do Dono (Configurar Admin)"** para você criar seu login de administrador.

## Opção 2 — Servidor Node.js / Vercel com qualquer PostgreSQL (Neon, Supabase, Render, Railway)

1. Crie um arquivo `.env` baseado em [.env.example](.env.example) (ou configure nas variáveis de ambiente da Vercel/Render) com `DATABASE_URL=...`.
2. Rode `npm install && npm start`.
