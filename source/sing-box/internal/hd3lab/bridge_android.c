//go:build nf_hd3_lab && cgo

#include <android/log.h>
#include <jni.h>
#include "_cgo_export.h"

static JavaVM *vm;
static jobject vpn;
static jmethodID bind_fd;

void hd_event(const char *stage) {
    __android_log_print(ANDROID_LOG_INFO, "HD3", "stage=%s", stage);
}

long long hd_bind(int fd, long long generation) {
    JNIEnv *env;
    int attach = (*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) == JNI_EDETACHED;
    if (attach && (*vm)->AttachCurrentThread(vm, &env, NULL) != JNI_OK) return 0;
    jlong n = (*env)->CallLongMethod(env, vpn, bind_fd, fd, (jlong)generation);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        n = 0;
    }
    if (attach) (*vm)->DetachCurrentThread(vm);
    return n;
}

JNIEXPORT jboolean JNICALL Java_org_nf_Hd_runLab(JNIEnv *env, jobject self, jstring input) {
    if ((*env)->GetJavaVM(env, &vm) != JNI_OK) return JNI_FALSE;
    bind_fd = (*env)->GetMethodID(env, (*env)->GetObjectClass(env, self), "bind", "(IJ)J");
    if (!bind_fd) return JNI_FALSE;
    vpn = (*env)->NewGlobalRef(env, self);
    if (!vpn) return JNI_FALSE;
    const char *data = (*env)->GetStringUTFChars(env, input, NULL);
    int result = data && HDTest((char *)data);
    if (data) (*env)->ReleaseStringUTFChars(env, input, data);
    (*env)->DeleteGlobalRef(env, vpn);
    return result ? JNI_TRUE : JNI_FALSE;
}
