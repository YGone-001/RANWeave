# Configure-time CMake target-graph architecture gate.
#
# Enforces RAT isolation and shared-library boundaries across direct and
# transitive dependencies, including alias targets, INTERFACE_LIBRARY targets,
# imported targets, and generator expressions such as $<LINK_ONLY:...>.

function(_ranweave_resolve_target_alias out_var target_name)
    set(_current "${target_name}")
    set(_seen "")
    while (TARGET "${_current}")
        if (_current IN_LIST _seen)
            break()
        endif ()
        list(APPEND _seen "${_current}")
        get_target_property(_aliased "${_current}" ALIASED_TARGET)
        if (_aliased)
            set(_current "${_aliased}")
        else ()
            break()
        endif ()
    endwhile ()
    set(${out_var} "${_current}" PARENT_SCOPE)
endfunction()

function(_ranweave_extract_dep_tokens out_var raw_expr)
    set(_result "")
    set(_queue "${raw_expr}")
    while (_queue)
        list(POP_FRONT _queue _item)
        if ("${_item}" STREQUAL "")
            continue()
        endif ()

        string(FIND "${_item}" "$<" _genex_pos)
        if (_genex_pos EQUAL -1)
            string(REPLACE "," ";" _split_items "${_item}")
            foreach (_tok IN LISTS _split_items)
                string(STRIP "${_tok}" _tok)
                if (NOT "${_tok}" STREQUAL "")
                    list(APPEND _result "${_tok}")
                endif ()
            endforeach ()
            continue()
        endif ()

        # Scan for balanced $<...> expressions and unwrap target-producing forms.
        string(LENGTH "${_item}" _len)
        if (_genex_pos GREATER 0)
            string(SUBSTRING "${_item}" 0 ${_genex_pos} _prefix)
            list(APPEND _queue "${_prefix}")
        endif ()

        math(EXPR _idx "${_genex_pos} + 2")
        set(_depth 1)
        set(_colon_pos -1)
        set(_end_pos -1)
        while (_idx LESS _len)
            string(SUBSTRING "${_item}" ${_idx} 1 _ch)
            if (_ch STREQUAL "<" AND _idx GREATER 0)
                math(EXPR _prev "${_idx} - 1")
                string(SUBSTRING "${_item}" ${_prev} 2 _pair)
                if (_pair STREQUAL "$<")
                    math(EXPR _depth "${_depth} + 1")
                endif ()
            elseif (_ch STREQUAL ">")
                math(EXPR _depth "${_depth} - 1")
                if (_depth EQUAL 0)
                    set(_end_pos ${_idx})
                    break()
                endif ()
            elseif (_ch STREQUAL ":" AND _depth EQUAL 1 AND _colon_pos EQUAL -1)
                set(_colon_pos ${_idx})
            endif ()
            math(EXPR _idx "${_idx} + 1")
        endwhile ()

        if (_end_pos EQUAL -1)
            # Unterminated or non-standard fragment: skip safely without crashing.
            continue()
        endif ()

        math(EXPR _after "${_end_pos} + 1")
        if (_after LESS _len)
            math(EXPR _rem_len "${_len} - ${_after}")
            string(SUBSTRING "${_item}" ${_after} ${_rem_len} _suffix)
            list(APPEND _queue "${_suffix}")
        endif ()

        if (_colon_pos GREATER -1)
            math(EXPR _head_start "${_genex_pos} + 2")
            math(EXPR _head_len "${_colon_pos} - ${_head_start}")
            string(SUBSTRING "${_item}" ${_head_start} ${_head_len} _head)

            math(EXPR _body_start "${_colon_pos} + 1")
            math(EXPR _body_len "${_end_pos} - ${_body_start}")
            string(SUBSTRING "${_item}" ${_body_start} ${_body_len} _body)

            if (_head MATCHES "\\$<"
                OR _head STREQUAL "1"
                OR _head STREQUAL "LINK_ONLY"
                OR _head STREQUAL "BUILD_INTERFACE"
                OR _head STREQUAL "INSTALL_INTERFACE"
                OR _head STREQUAL "TARGET_NAME"
                OR _head STREQUAL "COMPILE_ONLY"
                OR _head STREQUAL "DEVICE_LINK"
                OR _head STREQUAL "HOST_LINK"
                OR _head STREQUAL "TARGET_FILE"
                OR _head STREQUAL "TARGET_LINKER_FILE"
                OR _head STREQUAL "TARGET_SONAME_FILE"
                OR _head STREQUAL "TARGET_OBJECTS")
                list(APPEND _queue "${_body}")
            elseif (_head STREQUAL "LINK_LIBRARIES" OR _head STREQUAL "INTERFACE_LINK_LIBRARIES")
                list(APPEND _queue "${_body}")
            endif ()
        endif ()
    endwhile ()
    set(${out_var} "${_result}" PARENT_SCOPE)
endfunction()

function(ranweave_require_no_target_dependency root forbidden)
    if (NOT TARGET "${root}")
        return()
    endif ()

    _ranweave_resolve_target_alias(_root_resolved "${root}")
    _ranweave_resolve_target_alias(_forbidden_resolved "${forbidden}")

    set(_pending "${_root_resolved}")
    set(_visited "")
    while (_pending)
        list(POP_FRONT _pending _target)
        _ranweave_resolve_target_alias(_resolved "${_target}")

        if (_target STREQUAL "${forbidden}"
            OR _target STREQUAL "${_forbidden_resolved}"
            OR _resolved STREQUAL "${forbidden}"
            OR _resolved STREQUAL "${_forbidden_resolved}")
            message(FATAL_ERROR "Architecture violation: '${root}' must not depend on '${forbidden}'")
        endif ()

        if (_resolved IN_LIST _visited)
            continue()
        endif ()
        list(APPEND _visited "${_resolved}")

        if (TARGET "${_resolved}")
            get_target_property(_type "${_resolved}" TYPE)
            set(_properties INTERFACE_LINK_LIBRARIES)
            if (NOT _type STREQUAL "INTERFACE_LIBRARY")
                list(PREPEND _properties LINK_LIBRARIES)
            endif ()

            foreach (_property IN LISTS _properties)
                get_target_property(_deps "${_resolved}" ${_property})
                if (_deps)
                    _ranweave_extract_dep_tokens(_tokens "${_deps}")
                    foreach (_tok IN LISTS _tokens)
                        list(APPEND _pending "${_tok}")
                    endforeach ()
                endif ()
            endforeach ()
        endif ()
    endwhile ()
endfunction()
