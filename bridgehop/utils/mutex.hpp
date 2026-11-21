#pragma once


#include "utils/platform.hpp"


namespace bhop::utils {

    template<platform::mutex mutex_t>
    class scoped_lock_t {
    public:
        explicit scoped_lock_t(mutex_t& lock) : m_lock(lock) {
            m_lock.take();
        }
        ~scoped_lock_t() {
            m_lock.give();
        }

        scoped_lock_t(scoped_lock_t&&)                 = delete;
        scoped_lock_t(const scoped_lock_t&)            = delete;
        scoped_lock_t& operator=(scoped_lock_t&&)      = delete;
        scoped_lock_t& operator=(const scoped_lock_t&) = delete;

    private:
        mutex_t& m_lock;
    };

} // namespace bhop::utils
