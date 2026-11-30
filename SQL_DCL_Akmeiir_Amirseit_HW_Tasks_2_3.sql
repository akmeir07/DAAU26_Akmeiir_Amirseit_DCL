/*
   SQL DCL Homework, Tasks 2 and 3
   Database: dvd_rental, PostgreSQL
   All commands run as postgres. To test as another role I use SET ROLE.
*/


/*
   PREPARATION
   Removes the roles and policies from a previous run, so the script
   can be run again. Table data is not changed.
*/

DROP POLICY IF EXISTS rental_client_own  ON rental;
DROP POLICY IF EXISTS payment_client_own ON payment;
DROP POLICY IF EXISTS rental_staff_all   ON rental;

ALTER TABLE rental  DISABLE ROW LEVEL SECURITY;
ALTER TABLE payment DISABLE ROW LEVEL SECURITY;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'client_mary_smith') THEN
        DROP OWNED BY client_mary_smith;
        DROP ROLE client_mary_smith;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rentaluser') THEN
        DROP OWNED BY rentaluser;
        DROP ROLE rentaluser;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rental') THEN
        DROP OWNED BY rental;
        DROP ROLE rental;
    END IF;
END $$;


/*
   TASK 2

   What was asked:
   Task 2. Implement role-based authentication model for dvd_rental database
   For each permission change:
   * Demonstrate both successful and denied access
   * Provide SQL query showing the error message when access is restricted

   What I did: I created the user rentaluser and the group rental, then gave
   and removed permissions step by step. After every change I tested it,
   so you can see when access works and when it is denied with an error.
*/


/*
   STEP 1. Create user rentaluser

   What was asked:
   1. Create a new user with the username "rentaluser" and the password "rentalpassword". Give the user the ability to connect to the database but no other permissions.

   What I did: I created the user, gave only CONNECT, and checked that
   reading a table is denied.
*/

CREATE ROLE rentaluser WITH LOGIN PASSWORD 'rentalpassword'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;

-- Only CONNECT on the current database, dvd_rental.
DO $$
BEGIN
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO rentaluser', current_database());
END $$;

SELECT rolname, rolcanlogin, rolsuper, rolbypassrls
FROM pg_roles
WHERE rolname = 'rentaluser';

SELECT has_database_privilege('rentaluser', current_database(), 'CONNECT') AS can_connect,
       has_table_privilege('rentaluser', 'customer', 'SELECT')            AS can_read_customer;

-- Successful: rentaluser works in the database.
-- Denied: ERROR: permission denied for table customer
SET ROLE rentaluser;
SELECT current_user;
SELECT * FROM customer LIMIT 5;
RESET ROLE;


/*
   STEP 2. Grant SELECT on customer

   What was asked:
   2. Grant "rentaluser" permission allows reading data from the "customer" table. Сheck to make sure this permission works correctly: write a SQL query to select all customers.

   What I did: I ran SELECT before the grant and it was denied, then gave
   SELECT on customer and ran the same query again. Now it works.
*/

-- Denied before the grant: ERROR: permission denied for table customer
SET ROLE rentaluser;
SELECT * FROM customer;
RESET ROLE;

GRANT SELECT ON customer TO rentaluser;

-- Successful after the grant: all 599 customers.
SET ROLE rentaluser;
SELECT * FROM customer;
RESET ROLE;


/*
   STEP 3. Create group role rental and add rentaluser to it

   What was asked:
   3. Create a new user group called "rental" and add "rentaluser" to the group.

   What I did: I created the group role rental without LOGIN, added
   rentaluser to it and checked the membership.
*/

CREATE ROLE rental NOLOGIN;

GRANT rental TO rentaluser;

SELECT r.rolname AS group_role, m.rolname AS member
FROM pg_auth_members am
JOIN pg_roles r ON r.oid = am.roleid
JOIN pg_roles m ON m.oid = am.member
WHERE r.rolname = 'rental';


/*
   STEP 4. Grant INSERT and UPDATE on rental to the group

   What was asked:
   4. Grant the "rental" group INSERT and UPDATE permissions for the "rental" table. Insert a new row and update one existing row in the "rental" table under that role.

   What I did: I showed that INSERT is denied before the grant. Then I gave
   the permissions to the group, and as rentaluser I inserted one row and
   updated one row inside a transaction. ROLLBACK keeps the real data safe.
*/

-- Denied before the grant: ERROR: permission denied for table rental
SET ROLE rentaluser;
INSERT INTO rental (rental_date, inventory_id, customer_id, staff_id)
VALUES (now(), 1, 1, 1);
RESET ROLE;

GRANT INSERT, UPDATE ON rental TO rental;

-- Also needed: rental_id comes from a sequence, so INSERT needs USAGE on it,
-- and UPDATE with WHERE has to read rows, so it needs SELECT.
GRANT USAGE ON SEQUENCE rental_rental_id_seq TO rental;
GRANT SELECT ON rental TO rental;

-- Valid foreign keys: inventory 1 is in store 1 and in stock, staff 1 works
-- in store 1, customer 1 exists, rental 11496 is not returned yet.
SELECT inventory_id, store_id, inventory_in_stock(inventory_id) AS in_stock
FROM inventory WHERE inventory_id = 1;
SELECT staff_id, first_name, last_name, store_id FROM staff WHERE staff_id = 1;
SELECT customer_id, first_name, last_name, store_id FROM customer WHERE customer_id = 1;
SELECT rental_id, rental_date, inventory_id, customer_id, return_date
FROM rental WHERE rental_id = 11496;

-- Successful after the grant: INSERT and UPDATE as rentaluser.
BEGIN;
SET ROLE rentaluser;

INSERT INTO rental (rental_date, inventory_id, customer_id, staff_id)
VALUES (now(), 1, 1, 1)
RETURNING rental_id, rental_date, inventory_id, customer_id, staff_id;

UPDATE rental
SET return_date = now()
WHERE rental_id = 11496
RETURNING rental_id, return_date, last_update;

ROLLBACK;

SELECT rental_id, return_date FROM rental WHERE rental_id = 11496;


/*
   STEP 5. Revoke INSERT from the group

   What was asked:
   5. Revoke the "rental" group's INSERT permission for the "rental" table. Try to insert new rows into the "rental" table make sure this action is denied.

   What I did: I removed INSERT, tried to insert a row and it was denied.
   Then I checked that UPDATE still works.
*/

REVOKE INSERT ON rental FROM rental;
REVOKE USAGE ON SEQUENCE rental_rental_id_seq FROM rental;

SELECT grantee, privilege_type
FROM information_schema.role_table_grants
WHERE table_name = 'rental' AND grantee = 'rental'
ORDER BY privilege_type;

-- Denied after the revoke: ERROR: permission denied for table rental
SET ROLE rentaluser;
INSERT INTO rental (rental_date, inventory_id, customer_id, staff_id)
VALUES (now(), 2, 1, 1);
RESET ROLE;

-- Successful: UPDATE still works.
BEGIN;
SET ROLE rentaluser;
UPDATE rental
SET return_date = now()
WHERE rental_id = 11496
RETURNING rental_id, return_date;
ROLLBACK;


/*
   STEP 6. Personalized role for one customer

   What was asked:
   6. Create a personalized role for any customer already existing in the dvd_rental database. The name of the role name must be client_{first_name}_{last_name} (omit curly brackets). The customer's payment and rental history must not be empty.

   What I did: I found customers with rentals and payments, chose MARY SMITH,
   showed that her history is not empty and created the role client_mary_smith.
*/

SELECT c.customer_id, c.first_name, c.last_name,
       COUNT(DISTINCT r.rental_id)  AS rentals,
       COUNT(DISTINCT p.payment_id) AS payments
FROM customer c
JOIN rental  r ON r.customer_id = c.customer_id
JOIN payment p ON p.customer_id = c.customer_id
GROUP BY c.customer_id, c.first_name, c.last_name
ORDER BY c.customer_id
LIMIT 5;

-- customer_id = 1, MARY SMITH
SELECT customer_id, store_id, first_name, last_name, email, active
FROM customer
WHERE customer_id = 1;

SELECT COUNT(*) AS rental_count  FROM rental  WHERE customer_id = 1;   -- 64
SELECT COUNT(*) AS payment_count FROM payment WHERE customer_id = 1;   -- 64

-- The name is unique, so the role points to one customer.
SELECT COUNT(*) AS customers_with_this_name
FROM customer
WHERE first_name = 'MARY' AND last_name = 'SMITH';

CREATE ROLE client_mary_smith WITH LOGIN PASSWORD 'clientpassword'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;

DO $$
BEGIN
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO client_mary_smith', current_database());
END $$;


/*
   TASK 3. ROW-LEVEL SECURITY

   What was asked:
   Task 3. Implement row-level security
   Read about row-level security (https://www.postgresql.org/docs/12/ddl-rowsecurity.html)
   Configure that role so that the customer can only access their own data in the "rental" and "payment" tables.
   Write a query to make sure this user sees only their own data and one to show zero rows or error
   As a result you have to demonstrate:
   * access to allowed records
   * denied access to other users’ records

   What I did: I checked the table owner and the role settings, gave the
   client SELECT on rental and payment, turned on RLS and made policies so
   she sees only rows with customer_id = 1. Then I tested her own rows and
   other customers' rows.
*/


/*
   Checks before the policies
*/

-- Tables are owned by postgres, not by the client, so RLS applies to her.
-- payment is a partitioned table, its rows are in payment_p2017_01 ... 06.
SELECT c.relname AS table_name, c.relkind AS kind,
       pg_get_userbyid(c.relowner) AS owner, c.relacl AS acl
FROM pg_class c
WHERE (c.relname IN ('rental', 'payment') OR c.relname LIKE 'payment\_p%')
  AND c.relkind IN ('r', 'p')
ORDER BY c.relname;

-- The client is not superuser, has no BYPASSRLS and is not a member of other roles.
SELECT rolname, rolsuper, rolbypassrls, rolinherit
FROM pg_roles
WHERE rolname = 'client_mary_smith';

SELECT r.rolname AS member_of
FROM pg_auth_members am
JOIN pg_roles r ON r.oid = am.roleid
JOIN pg_roles m ON m.oid = am.member
WHERE m.rolname = 'client_mary_smith';

-- Denied before the grant: ERROR: permission denied for table rental
SET ROLE client_mary_smith;
SELECT * FROM rental LIMIT 1;
RESET ROLE;


/*
   RLS POLICIES
*/

-- SELECT only on the parent table payment, not on its partitions.
GRANT SELECT ON rental, payment TO client_mary_smith;

ALTER TABLE rental  ENABLE ROW LEVEL SECURITY;
ALTER TABLE payment ENABLE ROW LEVEL SECURITY;

-- The client sees only rows of customer_id = 1. The id is fixed in the
-- policy, so she cannot change it.
CREATE POLICY rental_client_own ON rental
    FOR SELECT
    TO client_mary_smith
    USING (customer_id = 1);

CREATE POLICY payment_client_own ON payment
    FOR SELECT
    TO client_mary_smith
    USING (customer_id = 1);

-- The rental group from Task 2 keeps access to all rentals.
CREATE POLICY rental_staff_all ON rental
    FOR ALL
    TO rental
    USING (true)
    WITH CHECK (true);

-- FORCE ROW LEVEL SECURITY is not needed: the owner is postgres, a superuser,
-- and the client is not the owner.

SELECT relname, relrowsecurity AS rls_enabled, relforcerowsecurity AS rls_forced
FROM pg_class
WHERE relname IN ('rental', 'payment') AND relkind IN ('r', 'p');

SELECT tablename, policyname, roles, cmd, qual
FROM pg_policies
WHERE tablename IN ('rental', 'payment')
ORDER BY tablename, policyname;


/*
   ACCESS TESTS
*/

SET ROLE client_mary_smith;
SELECT current_user;

-- TEST 1. Allowed access: her own rentals and payments.
SELECT rental_id, rental_date, inventory_id, customer_id, return_date
FROM rental
ORDER BY rental_date
LIMIT 5;

SELECT payment_id, customer_id, rental_id, amount, payment_date
FROM payment
ORDER BY payment_date
LIMIT 5;

SELECT customer_id, COUNT(*) AS visible_rentals  FROM rental  GROUP BY customer_id;  -- 1 | 64
SELECT customer_id, COUNT(*) AS visible_payments FROM payment GROUP BY customer_id;  -- 1 | 64

-- TEST 2. Denied access to other customers' records: 0 rows.
SELECT * FROM rental  WHERE customer_id = 2;
SELECT * FROM payment WHERE customer_id = 2;
SELECT * FROM rental  WHERE rental_id = 1;

RESET ROLE;

-- Denied: she cannot turn RLS off.
-- ERROR: query would be affected by row-level security policy for table "rental"
SET ROLE client_mary_smith;
SET row_security = off;
SELECT COUNT(*) FROM rental;
RESET row_security;
RESET ROLE;

-- Denied: she cannot read a payment partition directly.
-- ERROR: permission denied for table payment_p2017_06
SET ROLE client_mary_smith;
SELECT * FROM payment_p2017_06 LIMIT 1;
RESET ROLE;

-- Denied: she cannot read other tables.
-- ERROR: permission denied for table customer
SET ROLE client_mary_smith;
SELECT * FROM customer LIMIT 1;
RESET ROLE;

-- Denied: she cannot change data.
-- ERROR: permission denied for table rental
SET ROLE client_mary_smith;
UPDATE rental SET return_date = now() WHERE rental_id = 1;
RESET ROLE;

-- rentaluser still sees all rentals with RLS on.
SET ROLE rentaluser;
SELECT COUNT(*) AS rentals_seen_by_staff FROM rental;
RESET ROLE;

-- postgres still sees all rows.
SELECT COUNT(*) AS all_rentals FROM rental;
SELECT COUNT(*) AS all_payments FROM payment;


/*
   REAL LOGIN TEST
   Log in as client_mary_smith, password clientpassword, and run:

SELECT current_user, session_user;
SELECT customer_id, COUNT(*) FROM rental  GROUP BY customer_id;
SELECT customer_id, COUNT(*) FROM payment GROUP BY customer_id;
SELECT * FROM rental  WHERE customer_id = 2;
SET ROLE rentaluser;

   Result: 1 | 64, 1 | 64, 0 rows, and
   ERROR: permission denied to set role "rentaluser"
*/
