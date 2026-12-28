CREATE TABLE "malicious_packages" (
	"purl_type" text NOT NULL,
	"name" text NOT NULL,
	"malware_id" text NOT NULL,
	"versions" text[] DEFAULT '{}'::text[] NOT NULL,
	"ranges" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"published_at" timestamp with time zone,
	CONSTRAINT "malicious_packages_purl_type_name_malware_id_pk" PRIMARY KEY("purl_type","name","malware_id"),
	CONSTRAINT "malicious_packages_malware_id_check" CHECK (malware_id ~ '^MAL-[0-9]{4}-[0-9]{1,9}$')
);
--> statement-breakpoint
CREATE TABLE "package_publications" (
	"purl_type" text NOT NULL,
	"name" text NOT NULL,
	"first_published_at" timestamp with time zone,
	"checked_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "package_publications_purl_type_name_pk" PRIMARY KEY("purl_type","name")
);
--> statement-breakpoint
CREATE INDEX "malicious_packages_malware_idx" ON "malicious_packages" USING btree ("malware_id");