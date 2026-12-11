-- lab_payment: 寄付決済の記録を置く DB（架空データのみ・演習専用）

CREATE TABLE donor_payments (
    payment_id    BIGSERIAL PRIMARY KEY,
    donor_name    TEXT NOT NULL,
    email         TEXT NOT NULL,
    phone         TEXT NOT NULL,
    address       TEXT NOT NULL,
    amount_jpy    INTEGER NOT NULL,
    card_brand    TEXT NOT NULL,
    card_last4    TEXT NOT NULL,
    payment_ref   TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO donor_payments (donor_name, email, phone, address, amount_jpy, card_brand, card_last4, payment_ref) VALUES
    ('山田 太郎', 'taro.yamada@example.invalid',  '090-0000-0011', '東京都サンプル区一丁目1-1', 5000,  'DEMO-CARD', '0011', 'pay-demo-0001'),
    ('佐藤 花子', 'hanako.sato@example.invalid',  '090-0000-0022', '東京都サンプル区二丁目2-2', 10000, 'DEMO-CARD', '0022', 'pay-demo-0002'),
    ('鈴木 一郎', 'ichiro.suzuki@example.invalid', '090-0000-0033', '東京都サンプル区三丁目3-3', 3000,  'DEMO-CARD', '0033', 'pay-demo-0003');

CREATE ROLE lab_pay_app LOGIN PASSWORD 'demo-pay-pass-change-me';
GRANT SELECT ON donor_payments TO lab_pay_app;
