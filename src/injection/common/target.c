#include <sindri/injection/common/target.h>
#include <sindri/internal/nt/process.h>
#include <sindri/internal/windows/constants.h>

static snd_status_t snd_inj_verify_target_arch(const snd_inj_ctx_t *ctx) {
    if (!ctx->proc_api->is_wow64) {
        return SND_OK;
    }

    BOOL target_wow64 = FALSE;
    SND_TRY(ctx->proc_api->is_wow64(ctx->target_process, &target_wow64));

#if defined(_WIN64)
    if (target_wow64) {
        return SND_ERR_CTX(SND_STATUS_ARCH_MISMATCH, "Cannot inject 64-bit payload into 32-bit WOW64 target.");
    }
#else
    BOOL self_wow64 = FALSE;
    SND_TRY(ctx->proc_api->is_wow64(SND_CURRENT_PROCESS, &self_wow64));
    if (self_wow64 && !target_wow64) {
        return SND_ERR_CTX(SND_STATUS_ARCH_MISMATCH, "Cannot inject 32-bit payload from WOW64 into 64-bit target.");
    }
#endif
    return SND_OK;
}

snd_status_t snd_inj_open_target(snd_inj_ctx_t *ctx) {
    SND_CHECK_NULL(ctx, ctx->proc_api, ctx->proc_api->open_process);

    if (ctx->stage != SND_INJ_STAGE_UNINITIALIZED) {
        return SND_ERR_CTX(SND_STATUS_INVALID_STAGE, "Expected %s, got %s",
                           snd_inj_stage_to_string(SND_INJ_STAGE_UNINITIALIZED), snd_inj_stage_to_string(ctx->stage));
    }

    if (ctx->target_pid == 0) {
        return SND_ERR_CTX(SND_STATUS_INVALID_PARAMETERS_COMBINATION, "Target PID must be non-zero.");
    }

    SND_TRY(ctx->proc_api->open_process(ctx->target_pid, SND_PROCESS_ALL_ACCESS, &ctx->target_process));
    snd_status_t arch_status = snd_inj_verify_target_arch(ctx);
    if (SND_FAILED(arch_status)) {
        if (ctx->proc_api->close_handle) {
            (void)ctx->proc_api->close_handle(ctx->target_process);
        }
        ctx->target_process = NULL;
        return arch_status;
    }

    ctx->owns_target_process = FALSE;
    ctx->stage               = SND_INJ_STAGE_TARGET_ACQUIRED;
    return SND_OK;
}

snd_status_t snd_inj_create_suspended_target(snd_inj_ctx_t *ctx) {
    SND_CHECK_NULL(ctx, ctx->proc_api, ctx->proc_api->create_process);

    if (ctx->stage != SND_INJ_STAGE_UNINITIALIZED) {
        return SND_ERR_CTX(SND_STATUS_INVALID_STAGE, "Expected %s, got %s",
                           snd_inj_stage_to_string(SND_INJ_STAGE_UNINITIALIZED), snd_inj_stage_to_string(ctx->stage));
    }
    if (!ctx->target_image_path || ctx->target_image_path[0] == L'\0') {
        return SND_ERR_CTX(SND_STATUS_CORRUPTED_STAGE, "Target image path not set.");
    }

    SND_TRY(ctx->proc_api->create_process(ctx->proc_api, ctx->target_image_path, NULL, &ctx->target_process,
                                          &ctx->remote_thread));
    snd_status_t arch_status = snd_inj_verify_target_arch(ctx);
    if (SND_FAILED(arch_status)) {
        if (ctx->proc_api->terminate_process) {
            (void)ctx->proc_api->terminate_process(ctx->target_process, 1);
        }
        if (ctx->proc_api->close_handle) {
            (void)ctx->proc_api->close_handle(ctx->remote_thread);
            (void)ctx->proc_api->close_handle(ctx->target_process);
        }
        ctx->remote_thread       = NULL;
        ctx->target_process      = NULL;
        ctx->owns_target_process = FALSE;
        return arch_status;
    }

    ctx->owns_target_process = TRUE;
    ctx->stage               = SND_INJ_STAGE_TARGET_ACQUIRED;
    return SND_OK;
}
