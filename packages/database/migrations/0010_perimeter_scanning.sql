ALTER TYPE "public"."scan_job_type" ADD VALUE 'perimeter';--> statement-breakpoint
CREATE TABLE "perimeter_expected_ports" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"target_id" uuid NOT NULL,
	"ip_address" "inet" NOT NULL,
	"port" integer NOT NULL,
	"protocol" text DEFAULT 'tcp' NOT NULL,
	"note" text,
	"review_by" date,
	"created_by" uuid,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"revoked_at" timestamp with time zone,
	"revoked_by" uuid,
	"revoke_reason" text,
	CONSTRAINT "perimeter_expected_ports_port_range" CHECK ("perimeter_expected_ports"."port" BETWEEN 1 AND 65535)
);
--> statement-breakpoint
CREATE TABLE "perimeter_groups" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"name" text NOT NULL,
	"description" text,
	"created_by" uuid,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "perimeter_groups_name_not_empty" CHECK (length(btrim("perimeter_groups"."name")) > 0)
);
--> statement-breakpoint
CREATE TABLE "perimeter_targets" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"group_id" uuid NOT NULL,
	"cidr" "cidr" NOT NULL,
	"label" text NOT NULL,
	"criticality" "criticality" DEFAULT 'medium' NOT NULL,
	"enabled" boolean DEFAULT true NOT NULL,
	"created_by" uuid,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	"disabled_at" timestamp with time zone,
	CONSTRAINT "perimeter_targets_enabled_consistent" CHECK ("perimeter_targets"."enabled" = ("perimeter_targets"."disabled_at" is null))
);
--> statement-breakpoint
CREATE TABLE "port_sweep_observations" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"result_id" text NOT NULL,
	"asset_id" uuid,
	"scan_job_id" uuid NOT NULL,
	"scan_job_target_id" uuid,
	"observed_at" timestamp with time zone NOT NULL,
	"checker" text NOT NULL,
	"checker_version" text NOT NULL,
	"result_status" "observation_result" NOT NULL,
	"evidence" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"ip_address" "inet" NOT NULL,
	"protocol" text DEFAULT 'tcp' NOT NULL,
	"port_from" integer NOT NULL,
	"port_to" integer NOT NULL,
	"open" integer NOT NULL,
	"closed" integer NOT NULL,
	"filtered" integer NOT NULL,
	"syn_proxy_suspected" boolean DEFAULT false NOT NULL,
	CONSTRAINT "port_sweep_observations_counts" CHECK ("port_sweep_observations"."open" >= 0 AND "port_sweep_observations"."closed" >= 0 AND "port_sweep_observations"."filtered" >= 0)
);
--> statement-breakpoint
ALTER TABLE "findings" ALTER COLUMN "domain_id" DROP NOT NULL;--> statement-breakpoint
ALTER TABLE "scan_jobs" ADD COLUMN "perimeter_target_id" uuid;--> statement-breakpoint
ALTER TABLE "findings" ADD COLUMN "perimeter_target_id" uuid;--> statement-breakpoint
ALTER TABLE "perimeter_expected_ports" ADD CONSTRAINT "perimeter_expected_ports_target_id_perimeter_targets_id_fk" FOREIGN KEY ("target_id") REFERENCES "public"."perimeter_targets"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "perimeter_expected_ports" ADD CONSTRAINT "perimeter_expected_ports_created_by_users_id_fk" FOREIGN KEY ("created_by") REFERENCES "public"."users"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "perimeter_expected_ports" ADD CONSTRAINT "perimeter_expected_ports_revoked_by_users_id_fk" FOREIGN KEY ("revoked_by") REFERENCES "public"."users"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "perimeter_groups" ADD CONSTRAINT "perimeter_groups_created_by_users_id_fk" FOREIGN KEY ("created_by") REFERENCES "public"."users"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "perimeter_targets" ADD CONSTRAINT "perimeter_targets_group_id_perimeter_groups_id_fk" FOREIGN KEY ("group_id") REFERENCES "public"."perimeter_groups"("id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "perimeter_targets" ADD CONSTRAINT "perimeter_targets_created_by_users_id_fk" FOREIGN KEY ("created_by") REFERENCES "public"."users"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "port_sweep_observations" ADD CONSTRAINT "port_sweep_observations_asset_id_assets_id_fk" FOREIGN KEY ("asset_id") REFERENCES "public"."assets"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "port_sweep_observations" ADD CONSTRAINT "port_sweep_observations_scan_job_id_scan_jobs_id_fk" FOREIGN KEY ("scan_job_id") REFERENCES "public"."scan_jobs"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "port_sweep_observations" ADD CONSTRAINT "port_sweep_observations_scan_job_target_id_scan_job_targets_id_fk" FOREIGN KEY ("scan_job_target_id") REFERENCES "public"."scan_job_targets"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "perimeter_expected_ports_active_key" ON "perimeter_expected_ports" USING btree ("ip_address","port","protocol") WHERE "perimeter_expected_ports"."revoked_at" is null;--> statement-breakpoint
CREATE INDEX "perimeter_expected_ports_target_idx" ON "perimeter_expected_ports" USING btree ("target_id");--> statement-breakpoint
CREATE UNIQUE INDEX "perimeter_groups_name_key" ON "perimeter_groups" USING btree ("name");--> statement-breakpoint
CREATE UNIQUE INDEX "perimeter_targets_cidr_active_key" ON "perimeter_targets" USING btree ("cidr") WHERE "perimeter_targets"."disabled_at" is null;--> statement-breakpoint
CREATE INDEX "perimeter_targets_group_idx" ON "perimeter_targets" USING btree ("group_id");--> statement-breakpoint
CREATE UNIQUE INDEX "port_sweep_observations_result_id_key" ON "port_sweep_observations" USING btree ("result_id");--> statement-breakpoint
CREATE INDEX "port_sweep_observations_asset_time_idx" ON "port_sweep_observations" USING btree ("asset_id","observed_at");--> statement-breakpoint
CREATE INDEX "port_sweep_observations_job_idx" ON "port_sweep_observations" USING btree ("scan_job_id");--> statement-breakpoint
CREATE INDEX "port_sweep_observations_ip_time_idx" ON "port_sweep_observations" USING btree ("ip_address","observed_at" DESC NULLS LAST);--> statement-breakpoint
ALTER TABLE "scan_jobs" ADD CONSTRAINT "scan_jobs_perimeter_target_id_perimeter_targets_id_fk" FOREIGN KEY ("perimeter_target_id") REFERENCES "public"."perimeter_targets"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "findings" ADD CONSTRAINT "findings_perimeter_target_id_perimeter_targets_id_fk" FOREIGN KEY ("perimeter_target_id") REFERENCES "public"."perimeter_targets"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "scan_jobs_perimeter_target_idx" ON "scan_jobs" USING btree ("perimeter_target_id","created_at");--> statement-breakpoint
CREATE UNIQUE INDEX "scan_jobs_one_active_per_perimeter_profile" ON "scan_jobs" USING btree ("perimeter_target_id","profile") WHERE "scan_jobs"."status" IN ('queued', 'claimed', 'running');--> statement-breakpoint
CREATE INDEX "findings_perimeter_target_status_idx" ON "findings" USING btree ("perimeter_target_id","status");--> statement-breakpoint
ALTER TABLE "scan_jobs" ADD CONSTRAINT "scan_jobs_perimeter_target_required" CHECK ("scan_jobs"."job_type"::text <> 'perimeter' OR "scan_jobs"."perimeter_target_id" IS NOT NULL OR "scan_jobs"."status" IN ('succeeded', 'failed', 'cancelled'));--> statement-breakpoint
ALTER TABLE "scan_jobs" ADD CONSTRAINT "scan_jobs_one_subject" CHECK ("scan_jobs"."domain_id" IS NULL OR "scan_jobs"."perimeter_target_id" IS NULL);--> statement-breakpoint
ALTER TABLE "findings" ADD CONSTRAINT "findings_one_subject" CHECK (("findings"."domain_id" IS NULL) <> ("findings"."perimeter_target_id" IS NULL));--> statement-breakpoint
-- Seed (hand-added): perimeter profiles (perimeter IP scanning). Server-defined; validated with
-- scanProfileConfigSchema. The full sweep uses `portSweep` in place of an explicit port list.
INSERT INTO "scan_profiles" ("key", "name", "description", "version", "config", "default_schedule") VALUES
  ('perimeter_quick', 'Perimeter quick', 'Approved-network IP ranges: TCP connect on a curated exposure port list, service identification and IP-literal HTTP/TLS checks. Requires an active approved network.', 1, '{"active":true,"checks":["tcp_ports","service_identification","perimeter_web"],"tcpPorts":[21,22,23,80,111,135,139,443,445,541,873,1433,1521,2049,2375,2376,3306,3389,4443,5432,5601,5900,5985,5986,5984,6379,6443,8080,8443,8888,9200,10250,10443,11211,15672,27017],"timeouts":{"connectMs":5000,"readMs":10000,"targetSeconds":600},"concurrency":2,"ratePerSecond":1,"maxTargets":256}'::jsonb, 'daily'),
  ('perimeter_full', 'Perimeter full sweep', 'Approved-network IP ranges: TCP connect sweep of ports 1-65535, service identification on open ports and IP-literal HTTP/TLS checks. Rate-limited; requires an active approved network.', 1, '{"active":true,"checks":["tcp_ports","service_identification","perimeter_web"],"tcpPorts":[],"portSweep":{"from":1,"to":65535},"timeouts":{"connectMs":5000,"readMs":10000,"targetSeconds":2400},"concurrency":1,"ratePerSecond":10,"maxTargets":256}'::jsonb, 'weekly')
ON CONFLICT ("key") DO NOTHING;
