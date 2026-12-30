ALTER TABLE "review_replies" DROP CONSTRAINT IF EXISTS "review_replies_provider_check";--> statement-breakpoint
ALTER TABLE "scm_connections" DROP CONSTRAINT IF EXISTS "scm_connections_provider_check";--> statement-breakpoint
ALTER TABLE "scm_connections" DROP CONSTRAINT IF EXISTS "scm_connections_github_app_check";--> statement-breakpoint
ALTER TABLE "review_replies" ADD CONSTRAINT "review_replies_provider_check" CHECK (provider IN ('gitlab','github','azure','forgejo'));--> statement-breakpoint
ALTER TABLE "scm_connections" ADD CONSTRAINT "scm_connections_provider_check" CHECK (provider IN ('gitlab','github','azure','forgejo'));--> statement-breakpoint
ALTER TABLE "scm_connections" ADD CONSTRAINT "scm_connections_github_app_check" CHECK ((provider = 'gitlab' AND app_id IS NULL) OR (provider = 'github' AND app_id IS NOT NULL AND app_id ~ '^[0-9]{1,20}$') OR (provider = 'azure' AND app_id IS NULL) OR (provider = 'forgejo' AND app_id IS NULL));