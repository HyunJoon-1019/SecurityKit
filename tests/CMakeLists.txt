# 검증 스위트.
#
# 외부 프레임워크를 쓰지 않는다. test_harness.hpp 가 표준 헤더만으로
# 동작하므로, 구현부가 빠진 공개 저장소에서도 하네스 자체는 컴파일
# 검사가 된다.

set(SECURITYKIT_TESTS
    test_crypto
    test_password
    test_misc
)

foreach(T IN LISTS SECURITYKIT_TESTS)
    add_executable(${T} ${T}.cpp)
    target_link_libraries(${T} PRIVATE SecurityKit)

    # SecurityKit 은 정적 라이브러리라 PRIVATE 의존성인 mbedtls.lib 이
    # 링크 인터페이스에 $<LINK_ONLY:> 로 남는다. 경로는 PRIVATE 이어서
    # 전파되지 않으므로 여기서 다시 준다. (fat lib 이라 실제로는 이미
    # 병합돼 있지만 이름은 요구된다.)
    if(WIN32)
        target_link_directories(${T} PRIVATE "${THIRDPARTY_LIB_BASE}/$<CONFIG>")
    else()
        target_link_directories(${T} PRIVATE "${THIRDPARTY_LIB_BASE}")
    endif()
    target_include_directories(${T} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
    set_target_properties(${T} PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY
            "${CMAKE_SOURCE_DIR}/Output/${OS_OUT_DIR}/$<CONFIG>/tests"
    )
    if(MSVC)
        # 소스는 UTF-8 이다. 주지 않으면 MSVC 가 시스템 코드 페이지로 읽어
        # 한글 주석의 마지막 바이트가 줄바꿈을 먹는 일이 생긴다.
        target_compile_options(${T} PRIVATE /utf-8)
    endif()
    add_test(NAME ${T} COMMAND ${T})
endforeach()
