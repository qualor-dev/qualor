ALTER TABLE "api_tokens" DROP CONSTRAINT "api_tokens_kind_check";--> statement-breakpoint
ALTER TABLE "audit_events" DROP CONSTRAINT "audit_events_actor_type_check";--> statement-breakpoint
ALTER TABLE "api_tokens" ADD COLUMN "organization_id" uuid;--> statement-breakpoint
ALTER TABLE "api_tokens" ADD CONSTRAINT "api_tokens_organization_id_organizations_id_fk" FOREIGN KEY ("organization_id") REFERENCES "public"."organizations"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "api_tokens_organization_idx" ON "api_tokens" USING btree ("organization_id");--> statement-breakpoint
ALTER TABLE "api_tokens" ADD CONSTRAINT "api_tokens_kind_check" CHECK ((kind = 'personal' AND user_id IS NOT NULL AND project_id IS NULL AND organization_id IS NULL)
        OR (kind = 'project' AND project_id IS NOT NULL AND user_id IS NULL AND organization_id IS NULL
            AND scopes = ARRAY['analysis:write']::text[])
        OR (kind = 'organization' AND organization_id IS NOT NULL AND user_id IS NULL AND project_id IS NULL
            AND cardinality(scopes) >= 1
            AND scopes <@ ARRAY['read','projects:create','analysis:write']::text[]));--> statement-breakpoint
ALTER TABLE "audit_events" ADD CONSTRAINT "audit_events_actor_type_check" CHECK (actor_type IN ('user','token','system','anonymous'));