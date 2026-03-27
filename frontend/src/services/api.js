import axios from 'axios'
import toast from 'react-hot-toast'

const API_BASE = '/api/v1'

const api = axios.create({
    baseURL: API_BASE,
    timeout: 60000,
    headers: { 'Content-Type': 'application/json' },
})

api.interceptors.request.use(
    (config) => {
        const token = localStorage.getItem('access_token')
        if (token) {
            config.headers['Authorization'] = 'Bearer ' + token
        }
        return config
    },
    (error) => Promise.reject(error)
)

api.interceptors.response.use(
    (response) => response,
    async(error) => {
        const original = error.config
        if (error.response && error.response.status === 401 && !original._retry) {
            original._retry = true
            const refresh = localStorage.getItem('refresh_token')
            if (refresh) {
                try {
                    const res = await axios.post(API_BASE + '/auth/refresh', { refresh_token: refresh })
                    localStorage.setItem('access_token', res.data.access_token)
                    original.headers['Authorization'] = 'Bearer ' + res.data.access_token
                    return api(original)
                } catch {
                    localStorage.removeItem('access_token')
                    localStorage.removeItem('refresh_token')
                    window.location.href = '/login'
                    return Promise.reject(error)
                }
            } else {
                localStorage.removeItem('access_token')
                window.location.href = '/login'
                return Promise.reject(error)
            }
        }
        if (!error.response || error.response.status !== 401) {
            const message = (error.response && error.response.data && error.response.data.detail) || error.message || 'Request failed'
            toast.error(message)
        }
        return Promise.reject(error)
    }
)

export const authAPI = {
    login: (data) => api.post('/auth/login', data),
    register: (data) => api.post('/auth/register', data),
    refresh: (token) => api.post('/auth/refresh', { refresh_token: token }),
    me: () => api.get('/auth/me'),
    updateProfile: (data) => api.put('/auth/me', data),
    changePassword: (data) => api.post('/auth/change-password', data),
    listUsers: () => api.get('/auth/users'),
    toggleUser: (id) => api.patch('/auth/users/' + id + '/toggle-active'),
    logout: () => api.post('/auth/logout'),
}

export const casesAPI = {
    list: (params) => api.get('/cases/', { params: params || {} }),
    get: (id) => api.get('/cases/' + id),
    create: (data) => api.post('/cases/', data),
    update: (id, data) => api.put('/cases/' + id, data),
    delete: (id) => api.delete('/cases/' + id),
    getTimeline: (id) => api.get('/cases/' + id + '/timeline'),
    getEvidence: (id) => api.get('/cases/' + id + '/evidence'),
    getDashboard: () => api.get('/cases/stats/dashboard'),
}

export const uploadAPI = {
    uploadEvidence: (caseId, formData, onProgress) =>
        api.post('/upload/evidence/' + caseId, formData, {
            headers: { 'Content-Type': 'multipart/form-data' },
            timeout: 300000,
            onUploadProgress: (e) => {
                if (onProgress && e.total) onProgress(Math.round((e.loaded * 100) / e.total))
            },
        }),
    uploadBulk: (caseId, formData) =>
        api.post('/upload/evidence/' + caseId + '/bulk', formData, {
            headers: { 'Content-Type': 'multipart/form-data' },
            timeout: 600000,
        }),
    deleteEvidence: (id) => api.delete('/upload/evidence/' + id),
    getEvidenceInfo: (id) => api.get('/upload/evidence/' + id + '/info'),
}

export const analysisAPI = {
    run: (data) => api.post('/analysis/run', data),
    getResults: (evidenceId) => api.get('/analysis/results/' + evidenceId),
    getResult: (analysisId) => api.get('/analysis/result/' + analysisId),
    getCaseSummary: (caseId) => api.get('/analysis/case/' + caseId + '/summary'),
}

export const recoveryAPI = {
    carveFiles: (id) => api.post('/recovery/carve/' + id),
    analyzeFilesystem: (id) => api.post('/recovery/filesystem/' + id),
    reconstructTimeline: (id) => api.post('/recovery/timeline/' + id),
    getResults: (id) => api.get('/recovery/results/' + id),
}

export const reportsAPI = {
    generate: (caseId, data) => api.post('/reports/generate/' + caseId, data),
    list: () => api.get('/reports/'),
    listForCase: (caseId) => api.get('/reports/case/' + caseId),
    get: (id) => api.get('/reports/' + id),
    download: (id) => api.get('/reports/' + id + '/download', { responseType: 'blob' }),
    delete: (id) => api.delete('/reports/' + id),
}

export default api