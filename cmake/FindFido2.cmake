# Find the libfido2 library
#
#  FIDO2_INCLUDE_DIR - where to find fido.h
#  FIDO2_LIBRARIES   - libraries to link against
#  FIDO2_FOUND       - true if libfido2 was found

find_path(FIDO2_INCLUDE_DIR NAMES fido.h)
find_library(FIDO2_LIBRARY NAMES fido2)
mark_as_advanced(FIDO2_INCLUDE_DIR FIDO2_LIBRARY)

include(FindPackageHandleStandardArgs)
find_package_handle_standard_args(Fido2 REQUIRED_VARS FIDO2_LIBRARY FIDO2_INCLUDE_DIR)

if(FIDO2_FOUND OR Fido2_FOUND)
    set(FIDO2_LIBRARIES ${FIDO2_LIBRARY})
endif()
