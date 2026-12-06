CREATE TABLE "task_checks" (
	"id" uuid PRIMARY KEY NOT NULL,
	"project_id" uuid NOT NULL,
	"branch_id" uuid NOT NULL,
	"analysis_id" uuid NOT NULL,
	"run_id" uuid,
	"carried_from" uuid,
	"status" text DEFAULT 'waiting' NOT NULL,
	"reason" text,
	"detail" text,
	"requested_by" text,
	"head_sha" text,
	"diff_digest" char(64),
	"sources" jsonb,
	"requirements" jsonb,
	"rows" jsonb,
	"outside" jsonb,
	"requirements_total" integer DEFAULT 0 NOT NULL,
	"tested" integer DEFAULT 0 NOT NULL,
	"done_no_test" integer DEFAULT 0 NOT NULL,
	"partly_done" integer DEFAULT 0 NOT NULL,
	"not_found" integer DEFAULT 0 NOT NULL,
	"cant_check" integer DEFAULT 0 NOT NULL,
	"coverage_known" boolean DEFAULT false NOT NULL,
	"provider_host" text,
	"model" text,
	"model_calls" integer DEFAULT 0 NOT NULL,
	"tool_calls" integer DEFAULT 0 NOT NULL,
	"input_tokens" bigint DEFAULT 0 NOT NULL,
	"output_tokens" bigint DEFAULT 0 NOT NULL,
	"cost_micro_usd" bigint,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	"started_at" timestamp with time zone,
	"finished_at" timestamp with time zone,
	CONSTRAINT "task_checks_analysis_id_unique" UNIQUE("analysis_id"),
	CONSTRAINT "task_checks_status_check" CHECK (status IN ('waiting','running','done','skipped','failed','superseded')),
	CONSTRAINT "task_checks_reason_by_status" CHECK (CASE status WHEN 'skipped' THEN reason IS NOT NULL AND reason IN ('draft','closed','inactive','no_snapshot','snapshot_rejected','budget_spent','nothing_to_check','task_names_nothing','task_not_read') WHEN 'failed' THEN reason IS NOT NULL AND reason IN ('provider_error','bad_answer','time_limit','masking_failed','no_connection','merge_request_unreadable','internal') ELSE reason IS NULL END),
	CONSTRAINT "task_checks_detail_length" CHECK (char_length(detail) <= 200),
	CONSTRAINT "task_checks_requested_by_length" CHECK (char_length(requested_by) <= 255),
	CONSTRAINT "task_checks_head_sha_format" CHECK (head_sha ~ '^[0-9a-f]{40}([0-9a-f]{24})?$'),
	CONSTRAINT "task_checks_diff_digest_format" CHECK (diff_digest ~ '^[0-9a-f]{64}$'),
	CONSTRAINT "task_checks_counts_check" CHECK (requirements_total >= 0 AND tested >= 0 AND done_no_test >= 0 AND partly_done >= 0 AND not_found >= 0 AND cant_check >= 0 AND model_calls >= 0 AND tool_calls >= 0 AND input_tokens >= 0 AND output_tokens >= 0)
);
--> statement-breakpoint
ALTER TABLE "llm_requests" DROP CONSTRAINT "llm_requests_feature_check";--> statement-breakpoint
ALTER TABLE "task_checks" ADD CONSTRAINT "task_checks_project_id_projects_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."projects"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "task_checks" ADD CONSTRAINT "task_checks_branch_id_branches_id_fk" FOREIGN KEY ("branch_id") REFERENCES "public"."branches"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "task_checks" ADD CONSTRAINT "task_checks_analysis_id_analyses_id_fk" FOREIGN KEY ("analysis_id") REFERENCES "public"."analyses"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "task_checks" ADD CONSTRAINT "task_checks_run_id_review_runs_id_fk" FOREIGN KEY ("run_id") REFERENCES "public"."review_runs"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "task_checks" ADD CONSTRAINT "task_checks_carried_from_task_checks_id_fk" FOREIGN KEY ("carried_from") REFERENCES "public"."task_checks"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "task_checks_branch_idx" ON "task_checks" USING btree ("branch_id","created_at" DESC NULLS FIRST);--> statement-breakpoint
CREATE INDEX "task_checks_project_idx" ON "task_checks" USING btree ("project_id");--> statement-breakpoint
CREATE INDEX "task_checks_run_idx" ON "task_checks" USING btree ("run_id") WHERE run_id IS NOT NULL;--> statement-breakpoint
CREATE INDEX "task_checks_carried_from_idx" ON "task_checks" USING btree ("carried_from") WHERE carried_from IS NOT NULL;--> statement-breakpoint
CREATE INDEX "task_checks_active_idx" ON "task_checks" USING btree ("status") WHERE status IN ('waiting','running');--> statement-breakpoint
ALTER TABLE "llm_requests" ADD CONSTRAINT "llm_requests_feature_check" CHECK (feature IN ('explain','triage','fix','review','review-reply','task-check'));