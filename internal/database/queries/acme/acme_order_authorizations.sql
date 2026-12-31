-- name: InsertACMEOrderAuthorization :exec
INSERT INTO acme_order_authorizations (order_id, authorization_id)
VALUES (sqlc.arg(order_id), sqlc.arg(authorization_id))
ON CONFLICT DO NOTHING;

-- name: SelectACMEOrderIDsByAuthorizationIDAndAccountID :many
SELECT order_authz.order_id
FROM acme_order_authorizations AS order_authz
INNER JOIN acme_orders AS orders ON orders.id = order_authz.order_id
INNER JOIN acme_authorizations AS authz ON authz.id = order_authz.authorization_id
WHERE order_authz.authorization_id = sqlc.arg(authorization_id)
  AND orders.account_id = sqlc.arg(account_id)
  AND authz.account_id = sqlc.arg(account_id)
ORDER BY order_authz.order_id;
